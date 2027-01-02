# waf-base

Image de base du WAF Caddy + Coraza des apps de l'incubateur ADEME, publiée sur `ghcr.io/incubateur-ademe/waf-base`, paquet privé : les serveurs la tirent avec un PAT classic `read:packages`, et tout autre usage la reconstruit depuis ce dépôt public.
Le design est dans le dossier finops (`waf-coraza-design.md`, sections 5 à 8).

## Contenu

- `main.go` : Caddy 2.11.9 avec coraza-caddy v2.6.2 et caddy-ratelimit `5625512f`, Coraza épinglé au commit `12c67370`.
- `cmd/wafgen`, `internal/` : `wafgen check` (lint des formes, rendu fictif, `caddy validate`, attaque canonique en mémoire), `wafgen run` (rendu depuis les variables ops, contrôles de démarrage, drain à l'arrêt), `wafgen rev`, `wafgen provision`.
- `ops/Dockerfile`, `internal/ops` : image et commande `wafgen ops` du conteneur `waf-ops` d'outils. Boucle toutes les 5 minutes : pour chaque app `live` et Scalingo des stages de `WAF_OPS_STAGES`, règles du firewall Scalingo égales aux IP des VM de son stage si `LOCK_<APP>` est posée, chaque host rattaché à l'app en `host_header: visitor`, puis pulse updown (`waf-ops-ok`, ou `waf-ops-ko:` et les écarts) et état dans `/var/lib/waf-ops/etat.json`. L'app et la région Scalingo viennent de `UPSTREAM_<APP>`. L'API Scalingo passe par FGP : un blob d'API de lecture par région, tous chiffrés avec la clé `WAF_OPS_FGP_KEY` ; `wafgen ops fgp-scopes` rend les demandes de blobs. `wafgen ops controle` fait un passage à la demande, sans pulse. Toutes les heures, l'audit relit l'Activity Scalingo de chaque app depuis l'audit précédent (règle du firewall ou domaine ajouté ou retiré, `SCALINGO_FORBIDDEN_PAGE_URL` posée), puis, si l'app est verrouillée, attend le 403 du firewall sur son origine : racine, chemin aléatoire en POST, et chaque host en `visitor` envoyé à chacune des IP du routeur de la région. L'audit contrôle aussi, pour chaque app live des stages traités, que chaque host résout vers l'IP du répartiteur de son stage, ou vers les IP de ses VM s'il n'en a pas (ou vers Cloudflare pour une app `edge: cloudflare`), que le certificat servi par chaque VM, jointe par son IP privée derrière un répartiteur, et par le répartiteur est valide à plus de 21 jours de son échéance, et que `/__waf/ip` de chacun, appelé avec des en-têtes de proxy forgés (`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, `Forwarded`), rend une IP autre que l'IP forgée : par une IP publique, l'IP publique d'outils, la même pour toutes les VM et toutes les apps ; par le Private Network, son IPv4 privée, la même aussi ; puis, si `WAF_OPS_PROVISION` est posée (`{"project", "environment", "github_app", "base_ref", "vms": {"<vm>": {"server", "destination", "base_ref"}}}`, le `base_ref` d'une VM l'emportant sur le global, lui-même `{{team.WAF_BASE}}` par défaut), que le plan de `wafgen provision` est vide sur chaque VM, en lecture seule. Ses écarts restent dans le pulse jusqu'à l'audit suivant ; son curseur d'Activity est gardé dans l'état. `wafgen ops audit` fait un audit à la demande depuis ces curseurs, sans les avancer. Trois tâches facultatives s'ajoutent si leurs variables sont posées : la copie quotidienne d'`acme.json` de chaque VM de `WAF_OPS_ACME_VMS`, celles qui émettent les certificats (une VM qui copie ceux d'une autre derrière le répartiteur de charge n'y figure pas, et ne fait qu'une note), et la poussée des certificats sur les domaines Scalingo (`WAF_OPS_ACME_SSH_KEY`, `WAF_OPS_ACME_KNOWN_HOSTS`, `WAF_OPS_ACME_VMS`, `WAF_OPS_FGP_ECRITURE`), à blanc tant que `WAF_OPS_CERTS_POUSSEE` ne vaut pas `oui` ; l'audit GitHub horaire (`WAF_OPS_GITHUB_APP_ID`, `WAF_OPS_GITHUB_APP_KEY`) ; l'audit Cloudflare horaire (`CLOUDFLARE_API_TOKEN`). Une config incomplète n'est pas lancée et chaque pulse le dit. `wafgen ops certificats` montre à blanc les poussées prévues ; `wafgen ops github` et `wafgen ops cloudflare` font un audit à la demande, en lecture. La page de statut HTML (mode, LOCK, dépôt et dernière PR, règles et exclusions, écarts de chaque app) est régénérée dans `/var/lib/waf-ops/index.html` après chaque audit ou audit GitHub, ce dernier gardant le dossier `waf/` de chaque app dans `waf.json` ; `wafgen ops status` la rend sur la sortie standard. Si `WAF_OPS_STATUT_ADDR` (`:3000`) est posée, la boucle sert cette seule page en HTTP, derrière le forward-auth de Traefik ; `WAF_OPS_STATUT_URL`, son URL publique, va avec : chaque contrôle la demande sans session, et une réponse 2xx est un écart. Si `COOLIFY_TOKEN_ECRITURE` (jeton `SecOps` avec `write` et `deploy`) et `WAF_OPS_PROVISION` sont posées, la console sert aussi `/provision` et `/deployer` pour une app sur une VM de son stage, liés depuis la fiche : plan calculé avec le jeton de lecture, confirmation par la saisie du nom de l'app, POST refusé hors `Sec-Fetch-Site: same-origin`, une écriture à la fois. L'opérateur est revalidé auprès d'oauth2-proxy-ops par son cookie (`WAF_OPS_OAUTH2_URL`, `WAF_OPS_OAUTH2_COOKIE`, par défaut `https://auth.ops.incubateur.ademe.dev/oauth2/auth` et `_oauth2_proxy_ops`). Chaque écriture laisse une ligne JSON `kind=audit` sur la sortie standard, sans le plan. Si `WAF_OPS_API_ADDR` et `WAF_OPS_API_ALIAS` (`<org>/<repo>:<chemin>` de la table des alias) sont posées, avec la GitHub App de l'audit, une API JSON écoute sur sa propre adresse : `GET /v1/me` (utilisateur, rôle, startups) et `GET /v1/wafs` (état et configuration des WAF, limités aux startups de l'appelant). L'opérateur est lu auprès d'oauth2-proxy par son cookie (`WAF_OPS_API_OAUTH2_URL`, `WAF_OPS_API_OAUTH2_COOKIE`, par défaut `https://auth.interne.incubateur.ademe.dev/oauth2/auth` et `_oauth2_proxy_gh`). Les autres routes sont réservées à l'équipe `secops`. `POST /v1/checks/waf-app` contrôle une app à ajouter et rend son bloc d'inventaire, les fichiers du kit, le DNS à poser, les étapes suivantes et les entrées de CHANGELOG, sans rien écrire. `edge`, `edge_zones`, `canonical` et `host_header` y sont facultatifs. `POST /v1/plans`, `POST /v1/operations` et `GET /v1/operations/{id}` portent `waf.provision`, `waf.deploy`, `waf.set_upstream`, `waf.lock` et `waf.check`, avec les mêmes `COOLIFY_TOKEN_ECRITURE` et `WAF_OPS_PROVISION` que l'écran, et le même verrou d'écriture. Un plan sert une fois, pendant 15 minutes, et il est recalculé avant l'exécution. Ces opérations laissent une ligne JSON `kind=audit`, `source=waf-ops`. Les colonnes servies par les VM attendent la pile d'observabilité.
- `caddy/Caddyfile` : options globales, serveur `:2020` (santé, métriques, mode), catch-all 421. Les routes d'une app sont ajoutées en JSON par `wafgen run`.
- Log d'accès : `wafgen run` l'active sur le serveur `:8080`, en JSON sur stderr comme l'audit de Coraza. `client_ip` y porte l'IP du visiteur, celle de `CF-Connecting-IP` pour une app `edge`. Aucun en-tête n'y figure en brut : seuls `User-Agent`, `Referer` et `Content-Type` sont repris dans `user_agent`, `referer` et `content_type`. Dans `uri` comme dans `referer`, la valeur de chaque paramètre de query est remplacée par `REDACTED`. Le nom n'est conservé que s'il a la forme d'un nom court (40 caractères au plus, lettres, chiffres, `_.[]-`) suivi d'une valeur non vide : tout autre segment, un jeton base64 par exemple, est remplacé en entier. Le chemin est journalisé tel quel, y compris un jeton qui y figure (`/reset/<jeton>`). Les requêtes venues du loopback (autotest de `wafgen run`), `/__waf/healthz` et celles d'un host que l'app ne sert pas (421) n'y figurent pas. Les contrôles de `waf-ops` passent par Traefik et y figurent.
- `coraza/` : conf recommandée de Coraza 3.8.1 (SHA-256 vérifié au build), `10-moteur`, `20-planchers`, `90-garde-fous`.
- `crs/` : version et SHA-256 de la CRS 4.25.2 LTS, téléchargée et vérifiée au build.
- `policy/` : règles excluables, formes SecLang admises, origines par plateforme, schéma de `waf.yaml`.
- `lint/` : action appelée par les repos des startups, et modèle de workflow.
- `inventaire.yaml` : apps protégées, lu par `wafgen provision`. `canonical: <host>`, optionnel et propre à une app (refusé dans `defaults`), redirige en 301 les autres hosts de l'app vers ce host, après le rate limit et Coraza (`WAF_CANONICAL_HOST`). La 301 porte `Cache-Control: max-age=86400`, pour qu'un navigateur l'oublie au bout d'un jour si le canonique est inversé.
  - `edge: cloudflare`, optionnel et propre à une app : `wafgen provision` pose `WAF_EDGE_SECRET` (référence à `EDGE_SECRET_<APP>`, variable d'équipe créée par `provision --apply` si elle manque, 32 caractères au moins dans `[A-Za-z0-9_-]`, par exemple `openssl rand -hex 32`) et `WAF_EDGE`, retenue tant que cette variable d'équipe n'est pas remplie pour que l'app reste déployable. `edge_zones` liste les zones Cloudflare de l'app. Dans chacune, `provision --apply` (avec `CLOUDFLARE_API_TOKEN`, permissions Zone Read et Transform Rules Edit) pose la Transform Rule `waf-edge-<app>` de la phase `http_request_late_transform`, qui met ce secret dans `X-Ademe-Edge` sur les seuls hosts de l'app de cette zone (`http.host in {...}`), jamais sur toute la zone, dont les autres origines recevraient le secret. Une autre règle de la zone qui touche `X-Ademe-Edge` est signalée, jamais retirée. `wafgen ops` compare chaque heure ces règles à l'inventaire. L'audit DNS contrôle chaque host : un host d'une `edge_zones` résout vers Cloudflare seul, un host hors zone (autre DNS, autre zone) vers les VM WAF du stage seules ; sans `edge_zones`, l'un ou l'autre. Zone en SSL Full (strict), « Pseudo IPv4 » coupé pour que `CF-Connecting-IP` garde l'IPv6 du visiteur. Avec le secret, `CF-Connecting-IP` devient l'IP du visiteur pour le rate limit, Coraza, `/__waf/ip` et `X-Forwarded-For` ; sans lui, le WAF garde l'IP vue par Traefik. Pour toute app, `edge` ou non, aucun des deux en-têtes n'atteint l'origine, `X-Ademe-Edge` est retiré avant Coraza et des logs de Caddy : une règle posée avant le passage de l'app en `edge` ne fait pas fuir le secret.
  - `edge: proxy`, optionnel et propre à une app (refusé dans `defaults`) : pour un reverse proxy opéré par la startup devant le WAF (nginx ou autre), à la place de Cloudflare. Mêmes en-têtes et même secret qu'`edge: cloudflare` : `wafgen provision` pose `WAF_EDGE_SECRET` (référence à `EDGE_SECRET_<APP>`, créée par `provision --apply` si elle manque) et `WAF_EDGE=proxy` ; le proxy pose `X-Ademe-Edge: <secret>` et `CF-Connecting-IP: <IP du visiteur>`. La conf Caddy rendue est celle d'`edge: cloudflare`, octet pour octet (`wafgen check` le vérifie), et `wafgen run` contrôle au démarrage que `/__waf/ip` suit `CF-Connecting-IP` avec le secret et l'ignore sans. Les hosts de l'app sont internes, appelés par le seul proxy, et résolvent vers les IP des VM WAF de son stage, comme une app sans edge : l'audit DNS d'ops le contrôle. Pas d'`edge_zones`, ni règle ni audit Cloudflare. Ops transmet le secret à la startup par un canal sûr, ce que le plan de `provision` rappelle. Exemple nginx :

    ```nginx
    proxy_set_header X-Ademe-Edge "<EDGE_SECRET_<APP>>";
    proxy_set_header CF-Connecting-IP $remote_addr;
    ```

    Le secret n'est jamais versionné : ces lignes vivent dans un fichier inclus (`include`), présent sur la seule VM du proxy et lisible par root seul, hors du dépôt de l'app. `proxy_set_header` remplace un en-tête de même nom envoyé par le visiteur, mais ne s'hérite d'un niveau supérieur que si le niveau courant n'en définit aucun ([doc nginx](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header)) : inclure le fichier dans chaque `location` qui appelle le WAF. `$remote_addr` est l'IP du pair vu par nginx ; derrière un autre relais (CDN, load balancer), la corriger d'abord avec [`ngx_http_realip_module`](https://nginx.org/en/docs/http/ngx_http_realip_module.html), sinon le WAF verrait l'IP du relais.
  - `platform` : la plateforme de l'origine, une clé de `policy/origines.yaml` dont les motifs bornent `UPSTREAM_<APP>` au démarrage. `scalingo` se verrouille par son firewall applicatif (`LOCK_<APP>`), `koyeb` par le jeton `ORIGIN_TOKEN_<APP>`, envoyé dans `X-Ademe-Waf` et vérifié par un middleware de l'app. `scaleway-serverless` ([ADR 0002](docs/adr/0002-origines-scaleway-serverless.md)) : endpoint public `https://<namespace>-<conteneur>.functions.fnc.fr-par.scw.cloud` d'un conteneur en privacy `private`, appelé avec la clé secrète d'une application IAM dans `X-Auth-Token` (`ORIGIN_TOKEN_<APP>`, un UUID que `wafgen run` vérifie), dont la policy `ContainersPrivateAccess` est limitée par condition aux IP des VM WAF. `host_header: upstream` y est obligatoire, refusé sinon par l'inventaire et par `wafgen run` : Scaleway route d'après le Host. Le domaine du visiteur passe dans `X-Forwarded-Host`, posé par le WAF et jamais repris d'un saut précédent. Au démarrage, un 401 ou un 403 de l'origine arrête le conteneur. waf-ops ne contrôle pas encore le verrou de cette plateforme. `vm` : le Traefik d'une VM de la startup gérée par Coolify, joint par son IP publique sous un nom d'origine propre à la VM (`origine.<domaine>`), dont ce Traefik émet le certificat ; le `Host` du visiteur choisit l'app (`host_header: visitor`). Chaque nom est listé un par un dans `policy/origines.yaml`, jamais un host public, qui résoudrait vers le WAF. Pas encore de verrou : l'origine reste joignable en direct.
  - `vms` : les VM WAF par nom, avec leur stage (`prod` ou `preprod`) et leur IP publique, celle que le firewall des apps autorise. `private_ip`, leur IPv4 sur le Private Network, est requise pour une VM d'un stage qui a un répartiteur. `wafgen provision` ne traite que les apps du stage de `WAF_OPS_VM` et les nomme `waf-<app>-<vm>`. `stage: preprod`, optionnel et propre à une app (refusé dans `defaults`), la place sur les VM de preprod. Une app de même nom sur une autre VM est un jumeau : `provision` vérifie qu'il tourne sur un autre serveur, et ne repasse les domaines avec `force_domain_override` qu'après un 409 de Coolify dont chaque conflit désigne un jumeau. Un conflit avec une autre ressource de l'équipe arrête `provision`. `WAF_OPS_BASE_REF={{server.WAF_BASE}}` donne à chaque VM sa base, par une variable partagée de serveur que `provision` vérifie.
  - `load_balancers`, optionnel : l'IP publique du répartiteur de charge de chaque stage qui en a un (ADR 0001), une IPv4 publique qui n'est celle d'aucune VM. Le DNS des hosts du stage vise cette IP, et c'est elle que la page de statut et l'assistant `/ajout` donnent à poser. 80 et 443 des VM du stage sont fermés au public : l'audit DNS de waf-ops n'accepte que l'IP du répartiteur, et contrôle le certificat servi et `/__waf/ip` par le répartiteur et par chaque VM, jointe par sa `private_ip` sur le Private Network. Le firewall des apps autorise toujours l'IP de chaque VM, par où sortent les requêtes.
- `tests/exemple-tacct/` : le `waf/` d'exemple de la section 6 ; `tests/e2e/run.sh` : test de bout en bout local (Traefik, WAF, origine HTTPS factice).

## Le waf/ d'une app

`waf/Dockerfile`, identique partout :

```dockerfile
ARG WAF_BASE
FROM ${WAF_BASE}
```

Build local, sans accès au paquet privé :

```sh
docker build -t waf-base:local https://github.com/incubateur-ademe/waf-base.git#main
docker build --build-arg WAF_BASE=waf-base:local waf/
```

## Versions

`release.yml` publie deux familles d'images sur `ghcr.io/incubateur-ademe/waf-base`. Les deux sont attestées (build provenance) par ce workflow, sur `refs/heads/main`, par un runner hébergé par GitHub.

- **`main`.** Chaque push sur `main` qui ne touche pas que `inventaire.yaml` ou des fichiers `.md` construit l'image sur l'arbre du commit, la teste, la pousse sous le tag de travail `pending`, l'atteste, puis la publie sous `main-<sha>`, `<sha>` étant le commit complet (job `build`). Le job `main` déplace ensuite `:main` sur ce digest, seulement vers un commit qui descend de celui que `:main` désigne d'après son attestation. waf-preprod suit cette famille. `pending` ne se tire jamais.
- **Releases.** release-please tient à jour une PR de release, `chore(main): release X.Y.Z`, refaite sur `main` à chaque run (`always-update`). Elle ne touche que `CHANGELOG.md` et `.release-please-manifest.json`. Sa fusion publie `main-<sha>` du commit de fusion comme tout push, puis le job `release` crée le tag git `vX.Y.Z` et la release GitHub. Le job `semver` vérifie que ce tag désigne la fusion d'une PR de release-please et que l'attestation de `main-<sha>` est liée à ce commit, puis pose le tag d'image `vX.Y.Z` sur le même digest. waf-1 ne prend que ces images.

Un re-run ne réécrit rien : `build` échoue si `main-<sha>` existe, `semver` si `vX.Y.Z` existe sur un autre digest. `semver` tourne à chaque run et rattrape la dernière release si son tag d'image manque.

**Prérequis du job `release`**, qui seul lit un secret :
- une App GitHub dédiée, sans webhook, installée sur ce dépôt seul, avec Contents et Pull requests en écriture et rien d'autre (Metadata en lecture est imposé). Une PR ouverte avec `GITHUB_TOKEN` ne lancerait pas la CI ;
- l'environnement `release`, réservé à la branche `main` par une règle de déploiement, qui porte la variable `RELEASE_APP_CLIENT_ID` et le secret `RELEASE_APP_PRIVATE_KEY` de l'App, jamais au niveau du dépôt ni de l'organisation ;
- les labels `autorelease: pending` et `autorelease: tagged`.

Sans eux, `release` échoue à chaque push, et `build` et `main` publient quand même.

**Numéros et notes.** `CHANGELOG.md` ne retient que ce qui change à l'exécution du WAF. Trois filtres :
- le type : `feat`, `fix`, `perf`, `revert`, `deps`, `build`, `chore(deps)` et `build(deps)` ; les autres types sont masqués ;
- le scope : `ops`, `provision`, `inventaire`, `coolify`, `cloudflare`, `ghaudit` et `certs` sont masqués, car ce code part de `main` sans release. Un changement de l'exécution prend le scope du composant (`render`, `runner`, `lint`…) ;
- les dossiers : un commit dont tous les fichiers sont sous un dossier de `exclude-paths` est ignoré. Ce sont les dossiers que l'image n'embarque pas, et les paquets d'outillage. release-please ne compare que des dossiers : un fichier à la racine, le README par exemple, ne s'exclut pas.

Un paquet ou un scope d'outillage nouveau s'ajoute à `release-please-config.json`. Un commit masqué n'ouvre pas de release. `feat` monte le mineur, `fix` le correctif. Un `!` ou un pied `BREAKING CHANGE:` monte le majeur : il est réservé à ce qui casse le `waf/` d'une app.

Les tags `v1.<n>`, numérotés par run de `release.yml` jusqu'à la bascule sur release-please, ne bougent plus, `:v1` non plus. La première release est `v2.0.0` (`initial-version`) :
- elle se classe après tout `v1.<n>`, quel que soit le nombre de builds publiés avant la bascule (`v1.19` au 2026-11-20) ;
- elle ne se confond avec aucun, alors qu'un `v1.19.0` et le `v1.19` déjà publié seraient deux images différentes ;
- le changement de schéma casse la lecture des tags : `:v1` cesse de suivre `main`.

Ses notes partent du commit `0cf7092c` (`v1.11`, `bootstrap-sha`). Les tags git `v2.x` ne sont pas des versions de module Go, le chemin du module n'ayant pas de suffixe `/v2`. Rien n'importe `waf-base` comme module : l'action de lint reconstruit l'image depuis le source.

### Montée

waf-preprod prend chaque image `main-<sha>`, à la main tant que `waf-ops` ne le fait pas. waf-1 ne prend qu'une release. La variable `WAF_BASE` que lisent les apps d'une VM porte toujours un digest, `ghcr.io/incubateur-ademe/waf-base@sha256:<digest>`, jamais un tag. Une montée se finit par un redéploiement forcé des apps : sans `force`, Coolify garde l'image déjà construite.

Avant de monter waf-1 sur `vX.Y.Z`, l'opérateur vérifie, avec `gh` 2.103.3 ou plus récent et un `docker login ghcr.io` par un jeton `read:packages` :
1. les notes de `vX.Y.Z` : rien qui demande un geste sur les apps de waf-1. Chaque commit de `gh api repos/incubateur-ademe/waf-base/compare/<release précédente>...vX.Y.Z` (`0cf7092c` pour `v2.0.0`) y figure ou porte un type ou un scope masqué ;
2. le tag git, qui désigne un commit, fusion d'une PR de la branche `release-please--branches--main` :
   ```sh
   R=incubateur-ademe/waf-base
   gh api repos/$R/git/ref/tags/vX.Y.Z --jq '.object.type + " " + .object.sha'
   gh api repos/$R/commits/<sha>/pulls --jq '.[] | [.head.ref, .merge_commit_sha] | @tsv'
   ```
3. le digest de `vX.Y.Z`, égal à celui de `main-<sha>` :
   ```sh
   docker buildx imagetools inspect ghcr.io/$R:vX.Y.Z --format '{{json .Manifest}}' | jq -r .digest
   docker buildx imagetools inspect ghcr.io/$R:main-<sha> --format '{{json .Manifest}}' | jq -r .digest
   ```
4. l'attestation de ce digest, liée à ce commit, vérifiée sur le manifeste brut, sans que `gh` accède au registre :
   ```sh
   docker buildx imagetools inspect --raw ghcr.io/$R@<digest> > manifest.json
   shasum -a 256 manifest.json
   gh attestation verify manifest.json --repo $R \
     --signer-workflow $R/.github/workflows/release.yml \
     --source-ref refs/heads/main --source-digest <sha> --deny-self-hosted-runners
   ```
   Le SHA-256 du fichier redonne le digest ;
5. waf-preprod a servi ce digest 24 h au moins, pulse au vert, sans hausse des 403 ni des 5xx. Une PR de release se fusionne donc quand aucun autre merge n'est attendu sur `main` dans la journée. Sinon, waf-1 attend une release dont le digest a tenu 24 h.

### Suivi de `main` par `waf-ops`

`waf-ops` suivra `main` pour waf-preprod, et pour elle seule, en lisant :
1. le digest de `ghcr.io/incubateur-ademe/waf-base:main`, par l'API du registre ;
2. le manifeste brut de ce digest, dont le SHA-256 redonne le digest, puis son attestation, vérifiée comme ci-dessus sans `--source-digest`, avec `--format json`. Le commit source se lit dans le certificat, `.[0].verificationResult.signature.certificate.sourceRepositoryDigest`, et non dans le prédicat, que le workflow rédige ;
3. la position de ce commit par rapport à celui du digest que sert waf-preprod, lu de la même façon : `GET /repos/incubateur-ademe/waf-base/compare/<en service>...<nouveau>` doit répondre `ahead`.

Il écrira alors ce digest dans la variable `WAF_BASE` de waf-preprod et redéploiera ses apps avec `force`. Il ne lira jamais `vX.Y.Z` et ne touchera jamais la base de waf-1. Ce suivi demande à `waf-ops` plus d'accès qu'aujourd'hui : un jeton `read:packages` gardé, l'écriture des variables de serveur et le déploiement dans Coolify. Il devra aussi pouvoir se suspendre, pour garder le digest d'une release sur waf-preprod le temps de l'observer.

### Incidents de publication

- `build` ne publie `main-<sha>` qu'après l'attestation : un échec avant se relance tel quel. Une fois `main-<sha>` publié, relancer `build` échoue. On relance alors les jobs `main`, `release` ou `semver` seuls.
- S'il manque `main-<sha>` du commit de release (run de ce commit annulé, en échec, ou remplacé dans la file de concurrence), `semver` échoue dans le run qui crée la release. On relance le run du commit de release : son `semver` pose le tag.
- Une release dont le commit n'a pas d'image, parce que ses tests échouent, ne se monte pas. `semver` le signale en avertissement, et la release suivante la remplace.
- release-please lit l'historique de `main` jusqu'à la dernière release : on fusionne en squash, sans quoi les commits d'une branche plus anciens que cette release seraient perdus pour les notes.

## Développement

```sh
go vet ./... && go test ./... && tests/vuln/govulncheck.sh
docker build -t waf-base:local .
tests/e2e/run.sh waf-base:local
```

`tests/vuln/govulncheck.sh` (jq requis) échoue sur toute vulnérabilité appelée hors de `tests/vuln/ignorees.txt`, et sur toute ligne de ce fichier que govulncheck ne signale plus. Une entrée n'y entre que sans correctif publié et hors d'atteinte en service, motif à l'appui.
