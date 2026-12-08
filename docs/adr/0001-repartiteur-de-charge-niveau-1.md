# ADR 0001 : répartiteur de charge et plusieurs VM WAF par stage (niveau 1)

- **Statut** : proposé
- **Date** : 08/12/2026
- **Contexte de mesure** : [`docs/charge/tests-de-charge.md`](../charge/tests-de-charge.md)

## Contexte

Chaque stage n'a qu'une VM WAF : `waf-1` pour la prod, `waf-preprod` pour la
préprod (`vms:` de `inventaire.yaml`). Le DNS de chaque app pointe directement
sur l'IP flexible de la VM, et Traefik y termine le TLS. Il n'y a ni répartiteur
de charge ni scaling.

Ce que les tests de charge du 08/12/2026 ont montré sur `waf-1` (STANDARD3-X2C-8G,
2 vCPU, 8 Go, 500 Mbit/s) :

- **capacité** de l'ordre de 450 à 700 req/s, toutes apps confondues ; au-delà,
  le CPU de la VM sature ;
- **voisinage** : quand une app sature le CPU, les autres apps de la VM
  décrochent aussi (la prod de tacct a eu des délais dépassés pendant que la
  préprod de tacct était chargée) ;
- **mémoire** : un conteneur WAF trop chargé est tué à son plafond (512 Mio par
  défaut) puis relancé par Docker en quelques secondes, sans toucher les autres ;
- **reprise** : conteneurs en `unless-stopped`, Docker lancé au démarrage,
  `kernel.panic = 1`. Une VM figée sans plantage n'est relancée par personne ;
- **point unique de défaillance** : si `waf-1` tombe, toutes les apps de prod
  tombent.

La cible la plus haute connue, la prod de Nos Gestes Climat, est un pic de
12 000 req/min (200 req/s, 400 avec une marge de 2). Elle tient sur `waf-1`,
avec peu de marge. Le nombre d'apps doit croître (4 prod et 4 préprod dans un
premier temps).

**Il n'y a donc pas de besoin immédiat de capacité. Le besoin est la
disponibilité** : ne plus dépendre d'une seule VM par stage, et pouvoir ajouter
de la capacité sans refaire l'architecture.

## Décision

Pour chaque stage, placer **un répartiteur de charge Scaleway devant un groupe
fixe de VM WAF identiques** (« jumeaux »), agrandi à la main.

```text
DNS des apps → répartiteur de charge (IP fixe) → waf-1, waf-2… (réseau privé) → origines
```

- Chaque VM porte toutes les apps de son stage : c'est déjà le modèle de
  waf-base. Une VM déclarée dans `vms:` reçoit, par `wafgen provision`, une
  copie de chaque app de son stage (`waf-<app>-<vm>`), avec le même secret
  d'edge ; `provision` vérifie qu'un jumeau tourne sur un autre serveur.
- Le répartiteur joint les VM par le réseau privé de Coolify et vérifie leur
  santé ; une VM en panne sort du groupe.
- **Chaque VM doit pouvoir porter seule toute la charge du stage** : avec deux
  VM, une panne ne doit pas faire déborder l'autre.
- Ajouter de la capacité = créer une VM de plus, l'ajouter à Coolify, à `vms:`
  et au répartiteur, puis lancer `provision`.

## Ce que la décision demande

### Côté Scaleway et Coolify

1. **Seconde VM** (`waf-2` pour la prod) : même gabarit et même installation que
   `waf-1` (Docker, serveur Coolify, réseau privé, groupe de sécurité,
   `waf-egress`, Vector, node-exporter, options de Traefik, snapshots).
2. **IP privées réservées** (IPAM) pour chaque VM : celle de `waf-1`
   (172.16.12.5) est aujourd'hui attribuée automatiquement, non réservée.
3. **Répartiteur de charge** en fr-par-1, relié au réseau privé de Coolify,
   avec une IP flexible ; ports 80 et 443 ; contrôle de santé de chaque VM.
4. **IP du visiteur** : en mode TCP, le répartiteur masque l'IP du client.
   Activer le protocole PROXY entre le répartiteur et les VM, et le déclarer
   dans Traefik (`proxyProtocol.trustedIPs` de chaque entrypoint, limité aux IP
   du répartiteur). Les options `forwardedHeaders.trustedips` existantes (nginx
   des startups) restent valables, puisque Traefik voit alors la vraie IP source.
5. **Fermer 80 et 443 au public** sur les VM, une fois le répartiteur en place :
   seul le répartiteur les joint.

### Côté waf-base

6. **Certificats** : avec plusieurs VM, la validation Let's Encrypt d'une VM
   peut arriver sur une autre. À trancher :
   - le répartiteur déchiffre (certificats gérés par Scaleway) et transmet aux
     VM ;
   - ou les VM gardent le TLS et partagent leurs certificats (waf-ops copie
     déjà `acme.json` de chaque VM chaque jour) ;
   - ou validation par DNS, qui demande un accès API à chaque zone DNS.
7. **Contrôle DNS de waf-ops** : il attend aujourd'hui que chaque host résolve
   vers les IP des VM du stage (ou vers Cloudflare). Il devra accepter l'IP du
   répartiteur.
8. **Verrouillage des origines** (`LOCK_<APP>`) : le firewall Scalingo autorise
   les IP des VM du stage, déclarées dans `vms:`. Chaque nouvelle VM doit y
   figurer. Une passerelle publique Scaleway donnerait la même IP de sortie à
   toutes les VM et rendrait le verrou indépendant de leur nombre ; elle
   demanderait de déclarer cette IP à la place de celles des VM.
9. **`WAF_OPS_PROVISION`** : ajouter le serveur et la destination de chaque
   nouvelle VM (`vms`).

### Mise en service, app par app

10. Baisser le TTL, faire pointer le DNS de l'app vers l'IP du répartiteur (ou
    l'origine Cloudflare, ou le host interne appelé par le proxy de la startup),
    vérifier `/__waf/ip`, puis passer à l'app suivante.
11. Test de panne : arrêter une VM, vérifier que le trafic passe par l'autre et
    que la prod ne décroche pas.
12. Test de charge sur l'ensemble ([`docs/charge/`](../charge/)).

## Conséquences

- **Plus de point unique de défaillance** par stage, et une capacité qui
  s'ajoute VM par VM.
- **Coût** : une VM de plus par stage et un répartiteur de charge.
- **Exploitation** : chaque changement de configuration de VM (Traefik, gabarit,
  agents) se fait sur toutes les VM ; un redémarrage de Traefik ne coupe plus
  le service s'il est fait une VM après l'autre.
- **Le voisinage reste** : sur chaque VM, une app peut toujours saturer le CPU
  au détriment des autres. Le répartiteur répartit la charge, il ne l'isole pas.

## Alternatives écartées

- **Agrandir seulement la VM** (gabarit plus gros) : simple et rapide, mais
  garde le point unique de défaillance. Reste le premier levier de capacité,
  compatible avec cette décision.
- **Plusieurs IP dans le DNS, sans répartiteur** : pas de contrôle de santé ;
  une VM en panne continue de recevoir une partie des visiteurs. Seul un proxy
  de startup (le nginx de NGC) saurait l'écarter de lui-même.
- **Scaling automatique** (niveau 2) : des VM créées à la demande ne sont pas
  enregistrées dans Coolify et ne reçoivent aucun conteneur. Il faudrait des VM
  qui démarrent prêtes à servir, hors de Coolify, une IP de sortie fixe pour le
  verrou des origines et des certificats gérés par le répartiteur : une refonte
  du déploiement de waf-base, sans besoin qui la justifie aujourd'hui.

## Questions ouvertes

- Mode TLS du répartiteur (point 6).
- Contrôle de santé : port 443 en TCP, ou point de santé HTTP de Traefik.
- Fonctions exactes du répartiteur Scaleway (protocole PROXY, réseau privé,
  certificats) : à vérifier dans la documentation Scaleway avant la mise en
  œuvre.
- Ordre : `waf-preprod` d'abord, pour répéter sur la préprod.
