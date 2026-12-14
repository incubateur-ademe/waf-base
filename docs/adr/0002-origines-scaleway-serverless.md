# ADR 0002 : origines Scaleway Serverless, conteneur privé et clé IAM limitée aux VM WAF

- **Statut** : accepté le 14/12/2026 ; qualification de la plateforme à faire
  avant la première app
- **Date** : 14/12/2026
- **Première app** : prod de Que faire de mes objets et déchets (`qfdmod`), en
  cours de migration de Scalingo vers Scaleway Serverless Containers (projet
  `qfdmod-prod`)
- **Mise en œuvre** : ce dépôt (`policy/origines.yaml`, `internal/render`,
  `internal/runner`, `internal/provision`) ; application et policy IAM dans le
  dépôt privé `incubateur-ademe/infra`, `scaleway/iam/`

## Contexte

QFDMO passe sa prod de Scalingo à Scaleway Serverless Containers : un nginx
(cache, relais PostHog et IGN) devant la webapp Django, puis PostgreSQL managé.
L'équipe relie nginx, webapp et base par son propre VPC. Le WAF doit se placer
devant le nginx, à la place de l'app Scalingo.

Le design (`infra`, `docs/etudes/waf-coraza-design.md`, section 3.6) prévoyait
d'appeler un conteneur par son endpoint privé, `<conteneur>.<pn>.internal`, et
de le verrouiller par le réseau. `policy/origines.yaml` admettait ce motif, sans
rien derrière : ni CA, ni contrôle de démarrage, ni Host adapté.

Relu le 14/12/2026 dans la doc Scaleway (dépôt `scaleway/docs-content`) :

- les VM WAF sont dans le projet `incubateur-ademe`, sur le PN `coolify`. Une VM
  ne rejoint que les PN de son projet : le seul lien vers `qfdmod-prod` est un
  VPC Peering ;
- l'endpoint privé d'un conteneur n'est documenté que depuis le même VPC. À
  travers un peering, son nom prend un troisième label
  (`<ressource>.<pn>.<vpc>.internal`), et rien ne dit que son certificat, émis
  par une CA Scaleway, le couvre ;
- une route vers un VPC pairé vaut pour tout le VPC : outils, la VM preprod et
  ses review apps, le bastion joindraient l'origine sans passer par le WAF, sauf
  NACL sans état côté startup ;
- environ 29 €/mois par projet raccordé (IDR-0051 d'`infra`), donc un peering
  par startup Serverless, préprod comprise ;
- une condition IAM sur `request.ip` n'accepte que des IP publiques.

## Décision

- **Plateforme `scaleway-serverless`** : l'endpoint public
  `https://<namespace>-<conteneur>.functions.fnc.fr-par.scw.cloud` d'un
  conteneur en privacy `private`, région fr-par seule. Le motif `.internal` est
  retiré de `policy/origines.yaml`.
- **Verrou appliqué par Scaleway**, avant le conteneur : sans `X-Auth-Token`
  valide, la requête est refusée. Pour chaque startup, SecOps crée une
  application IAM `waf-<app>` dans l'organisation `incubateur-ademe`, avec une
  policy :
  - permission set `ContainersPrivateAccess`, sur le projet de la startup ;
  - condition :
    `resource.name == "<namespace>" && (request.ip == "78.232.54.148" || request.ip == "212.47.241.130")`,
    les IP de sortie des VM WAF du stage (`vms` de `inventaire.yaml`).

  La clé secrète de l'application devient la variable d'équipe
  `ORIGIN_TOKEN_<APP>` ; `wafgen provision` la relie à `ORIGIN_TOKEN`, comme le
  jeton Koyeb.
- **Le WAF pose `X-Auth-Token`** et remplace celui qu'enverrait un visiteur.
- **Host amont imposé** (`host_header: upstream`), refusé autrement par
  l'inventaire et par `wafgen run`. Scaleway route d'après le Host et ne connaît
  que les domaines déclarés sur le conteneur. Déclarer celui du visiteur exige
  un CNAME vers Scaleway et un défi HTTP-01, impossibles une fois le DNS sur le
  WAF.
- **`X-Forwarded-Host` porte le domaine du visiteur**, posé par le WAF et jamais
  repris d'un saut précédent : le serveur Caddy fait confiance aux plages
  privées (Traefik) et garderait sinon une valeur forgée. Les `Location` vers
  l'hôte amont sont réécrites en relatif, comme pour toute app en `upstream`.
- **Contrôle de démarrage** : `wafgen run` exige une clé au format UUID, puis
  appelle `/` avec elle ; un 401 ou un 403 arrête le conteneur.
- **Pas de règle `waf-egress`** pour ces origines. À la différence de Scalingo,
  le verrou ne tient pas à l'IP seule : un autre conteneur de la VM sort par la
  même IP mais n'a pas la clé.

## Côté startup

Hors de ce dépôt, à la charge de l'équipe de l'app :

- un conteneur nginx dédié au trafic du WAF, en privacy `private`, sans custom
  domain : un custom domain reste actif même endpoint public coupé, et
  contournerait le WAF ;
- le domaine du visiteur lu dans `X-Forwarded-Host` : contrôle du host,
  redirections, clé de cache, URL absolues ;
- l'IP du visiteur lue dans le premier élément de `X-Forwarded-For` : Scaleway y
  ajoute l'IP de la VM WAF, et `X-Real-IP` vaut cette dernière ;
- `X-Auth-Token` vidé avant tout relais (webapp, PostHog, tuiles).

## Conséquences

- Ni peering ni NACL, aucun coût. Une application et une policy IAM par startup.
- **Une VM WAF ajoutée** : son IP entre dans la condition de chaque policy avant
  qu'elle reçoive du trafic, comme sa règle dans le firewall Scalingo.
- **Rotation** : une application IAM porte plusieurs clés. Créer la nouvelle,
  mettre à jour `ORIGIN_TOKEN_<APP>`, redéployer les jumeaux, supprimer
  l'ancienne. L'échéance de chaque clé va dans `infra/todo.md`.
- La clé d'un Owner de l'organisation passe outre la condition d'IP (doc
  Scaleway) : accepté.
- **Écart au design** (section 3.6) : un jeton plutôt que le réseau. Mais ce
  jeton est imposé par la plateforme et non par un middleware de l'app, et il
  ne vaut que depuis les VM WAF.
- Le trafic WAF → conteneur passe par Internet, des IP publiques des VM vers
  Scaleway, en HTTPS vérifié contre un certificat public.
- **waf-ops ne contrôle pas encore ce verrou** : `controle` ignore les apps hors
  Scalingo. Une sonde suivra, une fois la réponse de refus relevée : un appel
  sans clé et un appel avec la clé depuis outils doivent être refusés.

## Qualification de la plateforme

Avant la première app, sur un conteneur de test en `private` dans un projet de
la startup, depuis une VM WAF puis depuis outils :

1. avec la clé, depuis la VM : 200 ;
2. sans clé : statut et corps du refus, pour que le contrôle de démarrage et la
   sonde le reconnaissent sans le confondre avec un 403 de l'app ;
3. avec la clé, depuis une autre IP : refus ;
4. Host : l'endpoint seul est servi, un Host de visiteur reçoit un refus ;
5. `X-Forwarded-Host` et `X-Forwarded-For` tels que reçus par le conteneur ;
6. un custom domain déclaré exige aussi la clé ;
7. latence ajoutée, et démarrage à froid si `min_scale` vaut 0.

## Alternatives écartées

- **VPC Peering et endpoint privé** : motif à trois labels, CA Scaleway à
  épingler dans l'image, nom TLS distinct du nom appelé, résolution `.internal`
  depuis Docker sur les VM. L'accès à travers un peering n'est pas prouvé, le
  VPC de l'incubateur serait exposé, et chaque startup coûterait un peering.
- **Endpoint public et jeton vérifié par l'app** (modèle Koyeb) : le verrou
  dépendrait du code et de la configuration de l'app.
- **Domaine du visiteur déclaré sur le conteneur** (Host du visiteur) : son
  certificat ne se renouvelle plus une fois le DNS sur le WAF, et ce domaine
  public contournerait le WAF.
