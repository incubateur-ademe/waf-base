# ADR 0001 : répartiteur de charge et plusieurs VM WAF par stage (niveau 1)

- **Statut** : accepté le 12/12/2026, mise en service en cours sur le stage
  prod
- **Date** : 08/12/2026
- **Amendé le** : 11/12/2026 (dimensionnement du groupe), 12/12/2026 (besoin et
  leviers de capacité, mode TLS, IP du visiteur, IP de sortie, répartiteur,
  mise en service en deux temps)
- **Contexte de mesure** : [`docs/charge/tests-de-charge.md`](../charge/tests-de-charge.md)
- **Mise en œuvre** : dépôt privé `incubateur-ademe/infra`, dossiers
  `scaleway/waf-2/` et `scaleway/waf-prod-lb/`

## Contexte

Chaque stage n'avait qu'une VM WAF : `waf-1` pour la prod, `waf-preprod` pour
la préprod (`vms:` de `inventaire.yaml`). Le DNS de chaque app pointait
directement sur l'IP flexible de la VM, et Traefik y terminait le TLS. Il n'y
avait ni répartiteur de charge ni scaling.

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

Au 08/12/2026, la cible la plus haute connue était la prod de Nos Gestes Climat
(NGC) : un pic de 12 000 req/min (200 req/s, 400 avec une marge de 2). Elle
tient sur `waf-1`, avec peu de marge. Le nombre d'apps doit croître (4 prod et
4 préprod dans un premier temps).

Depuis, impactco2 (`incubateur-ademe/impactco2`, sur Scalingo) doit passer
derrière le WAF, en direct, sans edge. Sa prod ne tient pas sur `waf-1` seule.
Métriques Scalingo sur 72 h, en moyennes par minute :

- 125 à 210 req/s en journée, 25 à 40 la nuit ;
- un pic de 27 852 req/min (464 req/s) le 10/12/2026 à 11 h 44, un autre vers
  285 req/s. On ne sait pas si le pic venait d'une seule IP ou de plusieurs ;
- au pic d'impactco2, le stage prod recevrait environ 500 req/s en comptant la
  charge ordinaire de NGC, pour une capacité mesurée de 450 à 700 req/s.

**Le besoin est donc double : la capacité et la disponibilité.** Il faut porter
le pic du stage prod, ne plus dépendre d'une seule VM par stage, et pouvoir
ajouter de la capacité sans refaire l'architecture.

## Décision

Pour le stage prod, placer **un répartiteur de charge Scaleway devant un groupe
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
- Le répartiteur partage la charge entre les VM du groupe : la capacité du
  groupe est la somme de celles des VM.
- **Dimensionnement du groupe**, refait à chaque app de prod ajoutée à
  l'inventaire :
  - toutes les VM en service, le groupe porte le pic du stage, c'est-à-dire le
    pic le plus haut connu d'une app plus la charge ordinaire des autres. Les
    pics de deux apps ne sont pas supposés tomber au même moment ;
  - avec une VM en moins (panne ou maintenance), les VM restantes portent la
    charge ordinaire du stage, hors pics. Un pic pendant ce temps peut les
    saturer, pour toutes les apps : ce mode dégradé est accepté.
- **Au 12/12/2026**, deux VM de 2 vCPU suffisent pour la prod, avec la borne
  basse de 450 req/s par VM : 900 req/s pour environ 500 au pic, et 450 pour
  245 au plus en journée ordinaire avec une VM en moins. On ne passe pas à
  8 vCPU, et impactco2 n'a pas de VM dédiée.
- **La préprod garde une seule VM**, `waf-preprod`, sans répartiteur. La mise
  en service ne s'y répète pas : les préprods de startups servies par le stage
  prod (tacct, qfdmod, NGC) en font le premier palier.

### Leviers de capacité

Deux façons d'ajouter de la capacité, compatibles entre elles. Avec 450 req/s
par VM de 2 vCPU :

| | Toutes les VM en service | Une VM en moins | Ce que ça demande |
| --- | --- | --- | --- |
| 3 VM de 2 vCPU | 1 350 req/s | 900 req/s | Une règle de firewall par app verrouillée, une copie de chaque app, une tâche de copie des certificats |
| 2 VM de 4 vCPU | environ 1 800 req/s | environ 900 req/s | Un changement de gabarit par VM, rien à configurer |

- **Ajouter une VM** : la créer, l'ajouter à Coolify, à `vms:`, à
  `WAF_OPS_PROVISION` et au répartiteur, poser son IP dans le firewall de
  chaque app verrouillée, puis lancer `provision`. Procédure : `infra`,
  `scaleway/waf-2/MISE-EN-PLACE.md`.
- **Agrandir les VM** : dans la console Scaleway, le changement de gabarit
  redémarre la VM sans la recréer, avec jusqu'à 5 minutes d'arrêt. Il se fait
  une VM après l'autre, hors pic : le répartiteur écarte celle qui redémarre.
  Il demande un disque en Block Storage. Rien ne change dans waf-base, dans
  Coolify ni dans le firewall Scalingo.
- **Toutes les VM du groupe s'agrandissent ensemble.** Le répartiteur ne regarde
  pas le CPU, et sa documentation ne montre aucun poids par serveur : chaque VM
  reçoit la même part du trafic. Avec une seule VM agrandie, le groupe sature
  quand la plus petite sature.
- La capacité d'une VM de 4 vCPU n'est pas mesurée. La seconde ligne suppose
  qu'elle double : à confirmer par un test de charge.

### Répartiteur

Créé le 12/12/2026 : `waf-prod`, LB-S en fr-par-1, IP flexible `78.232.40.107`,
sans IPv6, rattaché au réseau privé `coolify` avec l'IP réservée
`172.16.12.10`.

- **Port 443 en TCP** (passthrough), protocole PROXY v2 vers les VM.
- **Port 80 en HTTP**, sans protocole PROXY. Une route par chemin envoie
  `/.well-known/acme-challenge/` vers la VM émettrice des certificats (voir
  « Mode TLS et certificats »), le reste à tout le groupe.
- **Répartition** : round robin, fait pour des VM identiques. Elle se change
  sans coupure.
- **Contrôle de santé** : HTTP `GET /ping` sur le port 80, code 200, sans
  protocole PROXY. Il détecte un Traefik figé, et pas seulement un port ouvert.
- **Gabarit** : LB-S, 200 Mbit/s. Les tests de charge ont mesuré environ
  40 Mbit/s à 450 req/s. Il se change plus tard si besoin.
- **Pas d'HTTP/3** : il demande que le répartiteur déchiffre. Traefik ne
  l'annonce plus sur les VM derrière le répartiteur (`--entrypoints.https.http3`
  et port `443/udp` retirés).

### Mode TLS et certificats

Décidé le 12/12/2026. Le répartiteur ne déchiffre pas : Traefik garde le TLS et
les certificats sur chaque VM.

- **Challenge HTTP conservé, sur une seule VM émettrice** par stage (`waf-1`
  pour la prod). Derrière un répartiteur, la requête de validation de Let's
  Encrypt arrive sur une VM quelconque, et seule celle qui a demandé le
  certificat sait y répondre : d'où la route de challenge du port 80.
- **Les autres VM copient les certificats.** `waf-certs` (`infra`,
  `scaleway/waf-2/certs/`) lit toutes les 10 minutes l'`acme.json` de la VM
  émettrice par le réseau privé, avec une clé à commande forcée, et pose les
  certificats dans un fichier du provider file de Traefik, rechargé sans
  redémarrage. Il ne retire jamais un certificat encore valide, et ne touche
  pas au fichier en place si la lecture échoue.
- La VM va chercher les certificats, personne ne les lui pousse : aucun accès en
  écriture aux VM n'est ajouté.
- Traefik ne demande pas de certificat pour un domaine déjà couvert par un
  fichier (code de Traefik v3.6). Constaté sur `waf-2` : son `acme.json` est
  vide, et elle sert les certificats de `waf-1`.
- La copie quotidienne de waf-ops et la poussée vers Scalingo ne lisent que
  les VM de `WAF_OPS_ACME_VMS`, celles qui émettent (waf-base#63).
- Écartés : certificats gérés par le répartiteur, challenge DNS (voir
  « Alternatives écartées »).

### IP du visiteur

Décidé le 12/12/2026. En TCP, le répartiteur masque l'IP du client : il la
transmet par le protocole PROXY v2, et le Traefik de chaque VM ne lui fait
confiance que depuis l'IP privée du répartiteur
(`--entrypoints.https.proxyprotocol.trustedips=172.16.12.10/32`). Une connexion
venue d'une autre IP reste acceptée, son en-tête PROXY est ignoré : l'accès
direct aux VM continue de marcher. Les options `forwardedHeaders.trustedips`
existantes (nginx des startups) restent valables.

Vérifié le 12/12/2026 : par le répartiteur, `/__waf/ip` rend l'IP de
l'appelant, en direct comme à travers Cloudflare (secret d'edge et
`CF-Connecting-IP` compris). La limite de débit par IP reste donc juste.

### IP de sortie

Décidé le 12/12/2026. Chaque VM garde son IP flexible, déclarée dans `vms:` :
c'est elle que le firewall des origines autorise. waf-ops compare déjà le
firewall de chaque app à toutes les IP des VM de son stage. Une nouvelle VM
coûte une règle par app verrouillée, posée à la main avant qu'elle reçoive du
trafic.

### Inventaire et waf-ops

Décidé le 12/12/2026 (waf-base#64). La section `load_balancers` de
`inventaire.yaml` donne l'IP publique du répartiteur de chaque stage qui en a
un.

- **Audit DNS** : un host peut viser l'IP du répartiteur ou celle d'une VM de
  son stage, le temps de la bascule.
- **Certificat servi et `/__waf/ip`** : contrôlés par le répartiteur et par
  chaque VM.
- **Page de statut et assistant `/ajout`** : le DNS à poser est l'IP du
  répartiteur.
- **`WAF_OPS_PROVISION`** : un serveur et une destination par VM.

### Mise en service en deux temps

Décidé le 12/12/2026.

- **Aucune coupure planifiée.** Changer les options de Traefik demande de le
  redémarrer, soit environ 7 s de coupure mesurées sur `waf-1` : on ne le fait
  que sur une VM qui ne reçoit pas de trafic. La nouvelle VM entre donc seule
  derrière le répartiteur.
- **Les apps passent une par une**, au rythme des accès aux zones DNS de leurs
  hosts : tacct d'abord, puis les autres. L'accès direct aux VM (80 et 443
  publics) reste ouvert tant qu'un host vise encore une VM.
- **`waf-1` reste hors du répartiteur** tant que des apps lui arrivent en
  direct.

La bascule d'un host dépend du modèle de son app :

| Modèle | Où | Geste |
| --- | --- | --- |
| Direct | Zone DNS du host | Enregistrement A vers l'IP du répartiteur, TTL bas d'abord |
| `edge: cloudflare` | Zone Cloudflare | Origine de l'enregistrement proxifié vers l'IP du répartiteur, effet immédiat |
| `edge: proxy` | Zone DNS du host interne | Enregistrement A vers l'IP du répartiteur ; le proxy de la startup suit seul (le nginx de NGC relit le DNS toutes les 30 s) |

Le retour arrière remet l'IP de la VM. Avant chaque host, par l'IP du
répartiteur : certificat valide, page, attaque bloquée, `/__waf/ip` qui rend
l'IP de l'appelant. Après : les logs montrent le host servi par la VM
attendue.

## Mise en œuvre

### Fait le 12/12/2026

- `waf-2` (STANDARD3-X2C-8G, IP `212.47.241.130`, IP privée réservée
  `172.16.12.8`) installée comme `waf-1`, sans trafic d'abord : Coolify,
  `waf-egress`, proxy avec PROXY v2 et sans HTTP/3, copie des certificats,
  métriques, logs, pulse (sans check updown pour l'instant).
- Les cinq apps du stage prod (`tacct`, `tacct-preprod`, `qfdmod-preprod`,
  `ngc-preprod`, `ngc-prod`) créées et déployées sur `waf-2`, après la règle
  de firewall de son IP sur chaque app (waf-base#62).
- Répartiteur `waf-prod` créé, `waf-2` seule derrière lui, testé par son IP.
- tacct basculé : `tacct.ademe.fr`, `www.tacct.ademe.fr` et
  `preprod.tacct.ademe.fr` par Cloudflare, `tacct.incubateur.ademe.dev` et
  `facili-tacct.incubateur.ademe.dev` chez OVH. Les logs montrent ces hosts
  servis par `waf-2`.

### Fait les 13 et 14/12/2026

- Bascule DNS des autres apps vers le répartiteur : préprods de qfdmod et de
  NGC le 13/12, `facili-tacct.beta.gouv.fr`, `www` et `waf.nosgestesclimat.fr`
  le 14/12. Tous les hosts du stage prod visent le répartiteur.
- Entrée de `waf-1` dans le répartiteur, le 14/12 : options de Traefik comme
  sur `waf-2`, redémarrage, puis `172.16.12.5` ajoutée aux backends `waf-443`
  et `waf-80`. Aucune requête en échec pendant l'ajout.
- Politique de nouvelle tentative des deux backends passée à « Try a
  different server (redispatch) » : une connexion ratée sur une VM est
  retentée sur l'autre.

### Test de panne du 14/12/2026

Mesuré par une sonde : `/__waf/healthz` de cinq hosts par l'IP du
répartiteur, une nouvelle connexion par requête, deux par seconde environ,
5 s de délai.

- **Arrêt du proxy de `waf-2`** (Stop Proxy dans Coolify) : `waf-2` passe
  DOWN dans les deux backends, `waf-1` sert seule. Aucune requête en échec ni
  lente pendant l'arrêt, environ 200 requêtes.
- **Relance du proxy de `waf-2`** : deux requêtes sans réponse en 5 s, 177
  réussies sur 179 dans la minute. Le délai de la sonde est celui de connexion
  du répartiteur : sans doute des connexions envoyées à `waf-2` pendant son
  redémarrage, retentées sur `waf-1` après l'abandon de la sonde.
- **Conséquence** : pour une maintenance, retirer d'abord la VM des backends,
  redémarrer son proxy, puis l'y remettre une fois qu'il répond.
- **Non testé** : une VM figée ou éteinte, qui ne refuse pas les connexions.
  Chacune attendrait le délai de connexion (5 s) avant d'être retentée sur
  l'autre VM, jusqu'à ce que le contrôle de santé l'écarte (3 échecs, un
  contrôle toutes les 3 s).

Par le répartiteur, avec les deux VM : `/__waf/ip` rend l'IP de l'appelant
malgré un `X-Forwarded-For` forgé, et les Server Actions de NGC prod sont
acceptées.

### Fermeture des VM au public, le 14/12/2026

- waf-ops contrôle chaque VM par son IP privée (`private_ip` des VM dans
  l'inventaire, waf-base#71), et son audit DNS n'admet plus que l'IP du
  répartiteur.
- Règles entrantes 80 et 443 retirées du security group `waf-1`, partagé par
  `waf-1` et `waf-2`. Il n'a plus aucune règle entrante. Il n'est attaché
  qu'aux instances : il filtre le trafic public, pas le Private Network.
- Contrôlé ensuite : les IP publiques des VM ne répondent plus en 80, 443 ni
  22. Par le répartiteur comme par le DNS normal (Cloudflare pour tacct, nginx
  pour NGC), toutes les apps répondent. La sonde n'a vu aucun échec.
- IP privée de `waf-1` (`172.16.12.5`) non réservée dans l'IPAM. La seule voie
  documentée par Scaleway est de détacher la VM du Private Network, puis de la
  rattacher avec une IP réservée, ce qui la couperait. Une IP attribuée
  automatiquement reste stable tant que la VM reste attachée, même après un
  redémarrage.

## Conséquences

- **Plus de point unique de défaillance** pour le stage prod depuis l'entrée de
  `waf-1` dans le répartiteur le 14/12/2026, et une capacité qui s'ajoute VM
  par VM.
- **Coût** : une VM de plus pour la prod et un répartiteur LB-S.
- **Exploitation** : chaque changement de configuration de VM (Traefik, gabarit,
  agents) se fait sur toutes les VM ; un redémarrage de Traefik ne coupe plus
  le service s'il est fait une VM après l'autre.
- **Le voisinage reste** : sur chaque VM, une app peut toujours saturer le CPU
  au détriment des autres. Le répartiteur répartit la charge, il ne l'isole pas.
- **Une VM émettrice par stage** pour les certificats. Si elle tombe longtemps,
  plus rien ne se renouvelle. Traefik renouvelle 30 jours avant l'échéance, et
  waf-ops alerte quand le certificat servi par une VM passe sous 21 jours. Il
  faut alors désigner une autre VM à la main : route du répartiteur, tâches de
  copie et `WAF_OPS_ACME_VMS`.
- **Nouveau host** : les VM non émettrices n'ont son certificat qu'après la
  copie, au plus 10 minutes après son émission. Lancer la copie à la main
  avant de basculer le host.
- **Plus de HTTP/3** pour les apps derrière le répartiteur.
- **Deux versions d'Ubuntu** dans le groupe : `waf-1` en 24.04, `waf-2` en
  26.04. Les conteneurs sont les mêmes images ; seuls les scripts posés sur la
  VM (`waf-egress`, `waf-pulse`, `waf-certs`) en dépendent, et ils y passent
  leurs contrôles.

## Alternatives écartées

- **Agrandir seulement la VM** (gabarit plus gros), sans répartiteur : simple et
  rapide, mais garde le point unique de défaillance. Agrandir les VM du groupe
  reste un levier de capacité (voir « Leviers de capacité »).
- **Passerelle publique Scaleway** pour la sortie : elle donnerait la même IP de
  sortie à toutes les VM et rendrait le verrou des origines indépendant de leur
  nombre. Mais elle est zonale : un point unique de défaillance pour tout le
  trafic vers les origines, à moins d'en placer plusieurs, donc plusieurs IP à
  nouveau. L'inventaire refuse la même IP sur deux VM. À rediscuter si le
  nombre de règles de firewall à poser devient pénible.
- **Plusieurs IP dans le DNS, sans répartiteur** : pas de contrôle de santé ;
  une VM en panne continue de recevoir une partie des visiteurs. Seul un proxy
  de startup (le nginx de NGC) saurait l'écarter de lui-même.
- **Scaling automatique** (niveau 2) : des VM créées à la demande ne sont pas
  enregistrées dans Coolify et ne reçoivent aucun conteneur. Il faudrait des VM
  qui démarrent prêtes à servir, hors de Coolify, une IP de sortie fixe pour le
  verrou des origines et des certificats gérés par le répartiteur : une refonte
  du déploiement de waf-base, sans besoin qui la justifie aujourd'hui.
- **Le répartiteur déchiffre**, avec des certificats Let's Encrypt gérés par
  Scaleway : Scaleway n'émet que pour un host qui résout déjà vers l'IP du
  répartiteur. Il n'y aurait donc pas de certificat avant la bascule DNS, ni a
  priori pour un host proxifié par Cloudflare. `acme.json` ne serait plus la
  source de la poussée vers Scalingo.
- **Challenge DNS sur chaque VM** : chaque VM obtiendrait seule ses certificats,
  mais il faut un jeton d'API DNS sur chaque VM WAF. Chez Cloudflare, un jeton
  se limite à une zone entière, pas à un enregistrement : il pourrait modifier
  tout le DNS d'une startup. Il faut aussi un CNAME `_acme-challenge` par host
  dans les zones hors Cloudflare.

## Fonctions du répartiteur Scaleway

Relevé le 12/12/2026 dans le dépôt public `scaleway/docs-content`
(`pages/load-balancer/` et `pages/public-gateways/`), `www.scaleway.com`
refusant les requêtes automatiques.

- **Répartition** : round robin, least connections, first available. Aucune ne
  regarde le CPU. First available remplit une VM avant d'utiliser la suivante :
  écartée.
- **Santé** : contrôles TCP ou HTTP (méthode, chemin, code attendu, en-tête
  Host), toutes les 3 s par défaut. Une VM qui en rate 3 ne reçoit plus de
  trafic.
- **Protocole PROXY** : v1, v2, v2-ssl, v2-ssl-cn, par backend. Il peut être
  coupé pour les seuls contrôles de santé.
- **Réseau privé** : rattachement avec une IP réservée (IPAM).
- **TLS** : passthrough (TCP), terminaison ou bridging. Let's Encrypt géré
  seulement pour un host qui résout vers l'IP du répartiteur, sans wildcard,
  200 certificats au plus. L'import d'un certificat est possible.
- **Routes** : par SNI en TCP, par en-tête Host ou chemin d'URL en HTTP.
- **IP** : une IPv4 publique fixe, une IPv6 en option. Pas d'UDP.
- **Limites** : 200 Mbit/s et 20 000 connexions simultanées pour LB-S,
  500 Mbit/s et 50 000 pour LB-M.
- **Passerelle publique** : zonale, donc point unique de défaillance pour la
  sortie, à moins d'en placer plusieurs ; IPv4 seulement.

Non vérifié : les prix, et si la route par chemin couvre bien tout ce qui
commence par `/.well-known/acme-challenge/`. Une vraie émission de certificat
par `waf-1` derrière le répartiteur le dira ; d'ici là, l'alerte de waf-ops à
21 jours de l'échéance couvre un échec.

## Questions ouvertes

- **Remplacement du répartiteur par Scaleway** après une panne : vérifier qu'il
  joint toujours les VM depuis `172.16.12.10`, faute de quoi l'en-tête PROXY
  serait ignoré et tous les visiteurs partageraient sa limite de débit.
  `/__waf/ip`, contrôlé chaque heure par le répartiteur, le signalerait.
