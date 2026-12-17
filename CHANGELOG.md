# Changelog

Ce qui change à l'exécution du WAF dans l'image `ghcr.io/incubateur-ademe/waf-base`, release par release. Tri et numérotation : section [Versions](README.md#versions) du README.

## [2.5.2](https://github.com/incubateur-ademe/waf-base/compare/v2.5.1...v2.5.2) (2026-12-17)


### Corrections

* **moteur:** chunks Next.js à crochets admis sous /_next/static/ ([#86](https://github.com/incubateur-ademe/waf-base/issues/86)) ([5b826a9](https://github.com/incubateur-ademe/waf-base/commit/5b826a96c38afa92e5446fbe015621408befd233))

## [2.5.1](https://github.com/incubateur-ademe/waf-base/compare/v2.5.0...v2.5.1) (2026-12-17)


### Corrections

* **lint:** commentaire avant chaque instruction plus exigé ([#84](https://github.com/incubateur-ademe/waf-base/issues/84)) ([7b9e750](https://github.com/incubateur-ademe/waf-base/commit/7b9e750d3486f5b2cb2d4c2d56cc6a0d05ee8086))

## [2.5.0](https://github.com/incubateur-ademe/waf-base/compare/v2.4.0...v2.5.0) (2026-12-16)


### Nouveautés

* **origines:** plateforme vm, et entrées de Territoires en Transitions ([#81](https://github.com/incubateur-ademe/waf-base/issues/81)) ([f223a35](https://github.com/incubateur-ademe/waf-base/commit/f223a3562183267e6138bd53f0e07bfed1207b94))

## [2.4.0](https://github.com/incubateur-ademe/waf-base/compare/v2.3.0...v2.4.0) (2026-12-14)


### Nouveautés

* **origines:** Scaleway Serverless en conteneur privé, clé IAM limitée aux VM WAF ([#73](https://github.com/incubateur-ademe/waf-base/issues/73)) ([bd75f3c](https://github.com/incubateur-ademe/waf-base/commit/bd75f3c48b9e2b7e9c0a7ee5202e959de7d30a30))

## [2.3.0](https://github.com/incubateur-ademe/waf-base/compare/v2.2.0...v2.3.0) (2026-12-11)


### Nouveautés

* **render:** log d'accès de Caddy ([#50](https://github.com/incubateur-ademe/waf-base/issues/50)) ([f1e2367](https://github.com/incubateur-ademe/waf-base/commit/f1e2367b71f0e7827eeaade435efee676169362d))


### Corrections

* **go:** Go 1.27.5 et x/net 0.64.0, govulncheck avec exclusions motivées ([#54](https://github.com/incubateur-ademe/waf-base/issues/54)) ([3fb76ce](https://github.com/incubateur-ademe/waf-base/commit/3fb76ce569e025fd310b05766ac490be8b130374))

## [2.2.0](https://github.com/incubateur-ademe/waf-base/compare/v2.1.0...v2.2.0) (2026-12-10)


### Nouveautés

* **lint:** retrait de 922130 sous l'en-tête Next-Action ([#43](https://github.com/incubateur-ademe/waf-base/issues/43)) ([641b8db](https://github.com/incubateur-ademe/waf-base/commit/641b8dbb90d4fef6ca5ec21691906129abf2f6fa))

## [2.1.0](https://github.com/incubateur-ademe/waf-base/compare/v2.0.0...v2.1.0) (2026-12-07)


### Nouveautés

* **render:** edge proxy pour un reverse proxy de la startup devant le WAF ([#31](https://github.com/incubateur-ademe/waf-base/issues/31)) ([461e0fc](https://github.com/incubateur-ademe/waf-base/commit/461e0fcc88032f531a9ac98fc6f1197e5ac79ccb))


### Corrections

* **deps:** OpenTelemetry en 1.47.0 (GO-2026-6974, GO-2026-6975) ([#29](https://github.com/incubateur-ademe/waf-base/issues/29)) ([43e6575](https://github.com/incubateur-ademe/waf-base/commit/43e657551e1ba82c3e646c38849ba0aba5831f13))
* **deps:** paquets Alpine à jour, dont libcrypto3 3.5.10-r0 ([#34](https://github.com/incubateur-ademe/waf-base/issues/34)) ([d0bc12f](https://github.com/incubateur-ademe/waf-base/commit/d0bc12f75082a51aded7360166c13d7a4c65b4f1))

## 2.0.0 (2026-11-20)


### Corrections

* **render:** X-Ademe-Edge et CF-Connecting-IP retirés pour toute app ([#18](https://github.com/incubateur-ademe/waf-base/issues/18)) ([3ef6f93](https://github.com/incubateur-ademe/waf-base/commit/3ef6f93469f9490b371201a30263272e49d2d921))

## v1.x (avant release-please)

Images `v1.<n>` numérotées par run de `release.yml`, sans notes de version. La première release, `v2.0.0`, liste ce qui a changé depuis `v1.11` (commit `0cf7092c`).
