// Package provision aligne les apps WAF de Coolify sur l'inventaire : état voulu,
// plan des écarts, puis écriture sur demande.
package provision

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/incubateur-ademe/waf-base/internal/cloudflare"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

type API interface {
	ListApplications(ctx context.Context) ([]coolify.AppSummary, error)
	GetApplication(ctx context.Context, uuid string) (coolify.Application, error)
	ApplicationDestinations(ctx context.Context, uuid string) ([]coolify.Destination, error)
	GetDestination(ctx context.Context, uuid string) (coolify.Destination, error)
	ListGithubApps(ctx context.Context) ([]coolify.GithubApp, error)
	CreateApplication(ctx context.Context, body map[string]any) (string, error)
	UpdateApplication(ctx context.Context, uuid string, body map[string]any) error
	ListApplicationEnvs(ctx context.Context, uuid string) ([]coolify.Env, error)
	UpsertApplicationEnvs(ctx context.Context, uuid string, envs []coolify.EnvWrite) error
	ListTeamEnvs(ctx context.Context) ([]coolify.SharedEnv, error)
	ListServerEnvs(ctx context.Context, uuid string) ([]coolify.SharedEnv, error)
	CreateTeamEnv(ctx context.Context, e coolify.SharedEnvWrite) error
}

// Réseau Docker de la destination par défaut d'un serveur Coolify : un WAF qui
// s'y trouverait sortirait sans passer le firewall waf-egress.
const forbiddenNetwork = "coolify"

func ResourceName(app inventory.App, vm string) string {
	return "waf-" + app.Name + "-" + vm
}

// ---------- état voulu

type kind int

const (
	plain kind = iota
	domains
	repo
)

type field struct {
	key  string
	read string
	want any
	kind kind
}

func Domains(app inventory.App) []string {
	out := make([]string, 0, len(app.Hosts))
	for _, h := range app.Hosts {
		if app.Live {
			out = append(out, "https://"+h)
		} else {
			// Sans port : Coolify 4.7.5 retire :8080 du fqdn, à la création comme au
			// PATCH, et route vers ports_exposes (8080). Avec le port, le plan ne
			// convergeait jamais.
			out = append(out, "http://"+h)
		}
	}
	return out
}

func wantFields(app inventory.App) []field {
	s := func(k string) string { return "settings." + k }
	return []field{
		{"git_repository", "git_repository", app.Repo, repo},
		{"git_branch", "git_branch", app.Branch, plain},
		{"build_pack", "build_pack", "dockerfile", plain},
		{"base_directory", "base_directory", "/" + app.WafDir, plain},
		{"dockerfile_location", "dockerfile_location", "/Dockerfile", plain},
		{"watch_paths", "watch_paths", app.WafDir + "/**", plain},
		{"ports_exposes", "ports_exposes", "8080", plain},
		{"ports_mappings", "ports_mappings", nil, plain},
		{"domains", "fqdn", strings.Join(Domains(app), ","), domains},
		{"health_check_enabled", "health_check_enabled", true, plain},
		{"health_check_path", "health_check_path", "/healthz", plain},
		{"health_check_port", "health_check_port", 2020, plain},
		{"health_check_interval", "health_check_interval", 2, plain},
		{"health_check_retries", "health_check_retries", 3, plain},
		{"health_check_timeout", "health_check_timeout", 5, plain},
		{"health_check_start_period", "health_check_start_period", 60, plain},
		{"limits_memory", "limits_memory", app.LimitsMemory(), plain},
		{"limits_cpu_shares", "limits_cpu_shares", app.CPUWeight, plain},
		{"is_preview_deployments_enabled", s("is_preview_deployments_enabled"), false, plain},
		{"is_pr_deployments_public_enabled", s("is_pr_deployments_public_enabled"), false, plain},
		{"is_git_submodules_enabled", s("is_git_submodules_enabled"), false, plain},
		{"is_git_lfs_enabled", s("is_git_lfs_enabled"), false, plain},
		{"use_build_secrets", s("use_build_secrets"), false, plain},
		{"inject_build_args_to_dockerfile", s("inject_build_args_to_dockerfile"), false, plain},
		{"include_source_commit_in_build", s("include_source_commit_in_build"), false, plain},
		{"is_auto_deploy_enabled", s("is_auto_deploy_enabled"), true, plain},
		{"is_force_https_enabled", s("is_force_https_enabled"), app.Live, plain},
		{"stop_grace_period", s("stop_grace_period"), 20, plain},
	}
}

type envWant struct {
	key       string
	value     string
	buildtime bool
	shared    string
	// scope : portée de la variable partagée, scopeTeam par défaut.
	scope    string
	required bool
	// omitEmpty : sans valeur voulue, la variable n'est pas créée, et une valeur
	// en place est vidée plutôt que supprimée, le jeton SecOps n'ayant pas
	// l'ability delete. Coolify stocke null, que wafgen run lit comme absente.
	omitEmpty bool
	// gates : variable que provision ne pose pas tant que celle-ci n'est pas
	// utilisable. wafgen run refuse WAF_EDGE=cloudflare ou proxy sans WAF_EDGE_SECRET,
	// alors que sans WAF_EDGE il démarre en gardant l'IP vue par Traefik.
	gates string
}

func Ref(key string) string { return "{{team." + key + "}}" }

// failure dit ce que provoque la variable manquante : WAF_BASE, seule variable
// de build, casse le build ; les autres font refuser le démarrage à wafgen run,
// sauf le secret d'edge tant que WAF_EDGE n'est pas en place.
func (w envWant) failure(gateIdle bool) (would, does string) {
	switch {
	case gateIdle:
		return "le WAF garderait l'IP vue par Traefik", "le WAF garde l'IP vue par Traefik"
	case w.buildtime:
		return "le build échouerait", "le build échoue"
	}
	return "wafgen run refuserait de démarrer", "wafgen run refuse de démarrer"
}

const (
	scopeTeam   = "team"
	scopeServer = "server"
)

var reBaseRef = regexp.MustCompile(`^\{\{\s*(team|server)\.([A-Za-z0-9_]+)\s*\}\}$`)

// baseRef rend la portée et la clé quand BaseRef n'est qu'une référence
// d'équipe ou de serveur. Une variable de serveur donne sa base à chaque VM.
func baseRef(cfg Config) (scope, key string) {
	m := reBaseRef.FindStringSubmatch(strings.TrimSpace(cfg.BaseRef))
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

func wantEnvs(app inventory.App, cfg Config) []envWant {
	sfx := app.EnvSuffix()
	out := []envWant{
		{key: "WAF_TENANT", value: app.Name},
		{key: "WAF_HOSTS", value: strings.Join(app.Hosts, ",")},
		{key: "WAF_HOST_HEADER", value: app.HostHeader},
		{key: "WAF_PLATFORM", value: app.Platform},
		{key: "WAF_CRS_PLUGINS", value: strings.Join(app.CRSPlugins, ",")},
		{key: "WAF_CEILINGS", value: app.Ceilings.Env()},
		{key: "WAF_CANONICAL_HOST", value: app.Canonical, omitEmpty: true},
		{key: "UPSTREAM", shared: "UPSTREAM_" + sfx, required: true},
		{key: "WAF_DETECTION_UNTIL", shared: "DETECTION_UNTIL_" + sfx},
		{key: "WAF_UNINSPECTED_PATHS", shared: "UNINSPECTED_PATHS_" + sfx},
		{key: "WAF_FORCE_DETECTION", shared: "FORCE_DETECTION_" + sfx},
	}
	if render.OriginTokenHeader(app.Platform) != "" {
		out = append(out, envWant{key: "ORIGIN_TOKEN", shared: "ORIGIN_TOKEN_" + sfx, required: true})
	}
	edgeSecret := envWant{key: "WAF_EDGE_SECRET", omitEmpty: true}
	if app.Edge != "" {
		edgeSecret.shared, edgeSecret.required, edgeSecret.gates = cloudflare.SecretKey(app), true, "WAF_EDGE"
	}
	out = append(out, edgeSecret, envWant{key: "WAF_EDGE", value: app.Edge, omitEmpty: true})
	for i := range out {
		if out[i].shared != "" {
			out[i].value = Ref(out[i].shared)
		}
	}
	base := envWant{key: "WAF_BASE", value: cfg.BaseRef, buildtime: true}
	if scope, k := baseRef(cfg); k != "" {
		base.shared, base.scope, base.required = k, scope, true
	}
	return append(out, base)
}

// ---------- plan

type Change struct {
	Key, Old, New string
}

type EnvChange struct {
	Key, Old, New string
	Write         coolify.EnvWrite
}

type AppPlan struct {
	App  inventory.App
	Name string
	UUID string
	// Twins : apps de même nom sur les autres VM, contrôlées sur un autre
	// serveur. Elles tiennent déjà les domaines, que Coolify refuse (409) sans
	// force_domain_override.
	Twins     []string
	twinUUIDs map[string]bool
	Create    bool
	Fields    []Change
	Envs      []EnvChange
	// GenSecret : EDGE_SECRET_<APP> absente, créée avant les variables de l'app,
	// avec la valeur littérale de WAF_EDGE_SECRET si elle est valide (Adopt),
	// sinon tirée au hasard.
	GenSecret bool
	Adopt     bool
	Rules     []RulePlan
	Notes     []string
	patch     map[string]any
	secret    string
	literal   string
	// twinLiterals, twinUnreadable : WAF_EDGE_SECRET des jumeaux, lus pour ne
	// pas désapparier un WAF en service sur une autre VM.
	twinLiterals   []string
	twinUnreadable []string
}

// RulePlan est la règle waf-edge-<app> à poser dans une zone Cloudflare.
type RulePlan struct {
	Zone, Ref, Expression string
	// Create : règle absente ; NewSet : la zone n'a pas encore de ruleset pour la phase.
	Create, NewSet bool
	Ecarts         []string
	zoneID         string
	rulesetID      string
	ruleID         string
	want           cloudflare.Want
}

// Changed dit si l'app Coolify change.
func (a *AppPlan) Changed() bool {
	return a.Create || len(a.Fields) > 0 || len(a.Envs) > 0
}

func (a *AppPlan) pending() bool {
	return a.Changed() || a.GenSecret || len(a.Rules) > 0
}

type Plan struct {
	Apps        []AppPlan
	Notes       []string
	githubAppID int64
}

// Changes compte les changements que --apply écrirait. Une création compte pour un.
func (p *Plan) Changes() int {
	n := 0
	for i := range p.Apps {
		a := &p.Apps[i]
		if a.Create {
			n++
		} else {
			n += len(a.Fields)
		}
		n += len(a.Envs) + len(a.Rules)
		if a.GenSecret {
			n++
		}
	}
	return n
}

type shared struct {
	exists bool
	known  bool
	empty  bool
	locked bool
	scope  string
}

type sharedVars struct {
	team, server map[string]coolify.SharedEnv
}

func (v sharedVars) state(scope, key string) shared {
	m := v.team
	if scope == scopeServer {
		m = v.server
	}
	st := sharedState(m, key)
	st.scope = scope
	return st
}

func (s shared) where() string {
	if s.scope == scopeServer {
		return "variables partagées du serveur"
	}
	return "variables partagées de l'équipe"
}

// filled dit si la clé existe et n'est pas connue vide. Une valeur illisible
// compte comme remplie : la colonne value de Coolify est NOT NULL.
func (s shared) filled() bool { return s.exists && !(s.known && s.empty) }

func sharedState(m map[string]coolify.SharedEnv, key string) shared {
	e, ok := m[key]
	if !ok {
		return shared{}
	}
	if e.IsShownOnce {
		return shared{exists: true, locked: true}
	}
	if !e.Value.Set {
		return shared{exists: true}
	}
	return shared{exists: true, known: true, empty: e.Value.Null || strings.TrimSpace(e.Value.Value) == ""}
}

func (s shared) state() string {
	switch {
	case !s.exists:
		return "absente"
	case !s.known:
		return "illisible"
	case s.empty:
		return "vide"
	}
	return "remplie"
}

// opsAction est le geste ops qui rend la clé utilisable : la créer si elle est
// absente, la remplir si elle existe vide (l'UI refuse de recréer une clé existante).
func (s shared) opsAction(key string) string {
	if s.exists {
		return fmt.Sprintf("action ops : remplir %s dans l'UI Coolify (%s)", key, s.where())
	}
	return fmt.Sprintf("action ops : créer %s avec sa valeur dans l'UI Coolify (%s)", key, s.where())
}

func (s shared) unreadable(key string) string {
	cause := "jeton sans read:sensitive"
	if s.locked {
		cause = "variable verrouillée"
	}
	return fmt.Sprintf("valeur de %s illisible (%s) : non vérifiée", key, cause)
}

func lookup(app coolify.Application, path string) any {
	var cur any = map[string]any(app)
	for _, p := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

func norm(k kind, v any) string {
	var s string
	switch x := v.(type) {
	case nil:
		s = ""
	case string:
		s = x
	case bool:
		s = strconv.FormatBool(x)
	case int:
		s = strconv.Itoa(x)
	case int64:
		s = strconv.FormatInt(x, 10)
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	default:
		s = fmt.Sprint(x)
	}
	switch k {
	case domains:
		var l []string
		for _, d := range strings.Split(s, ",") {
			if d = strings.TrimRight(strings.ToLower(strings.TrimSpace(d)), "/"); d != "" {
				l = append(l, d)
			}
		}
		sort.Strings(l)
		s = strings.Join(l, ",")
	case repo:
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "https://github.com/")
		s = strings.TrimSuffix(s, ".git")
	}
	return s
}

func show(v any) string {
	s := norm(plain, v)
	if s == "" {
		return "(vide)"
	}
	return s
}

func fieldChanges(cur coolify.Application, app inventory.App, ghID int64) ([]Change, map[string]any) {
	var ch []Change
	patch := map[string]any{}
	for _, f := range wantFields(app) {
		old := lookup(cur, f.read)
		if norm(f.kind, old) != norm(f.kind, f.want) {
			ch = append(ch, Change{f.key, show(old), show(f.want)})
			patch[f.key] = f.want
		}
	}
	srcType, _ := lookup(cur, "source_type").(string)
	srcID := norm(plain, lookup(cur, "source_id"))
	if !strings.HasSuffix(srcType, "GithubApp") || srcID != strconv.FormatInt(ghID, 10) {
		ch = append(ch, Change{"source", fmt.Sprintf("%s #%s", show(srcType), show(srcID)), fmt.Sprintf("GithubApp #%d", ghID)})
		patch["github_app_uuid"] = nil
	}
	return ch, patch
}

func showEnv(key, v string) string {
	if (key == "ORIGIN_TOKEN" || key == "WAF_EDGE_SECRET") && !strings.Contains(v, "{{") && v != "" {
		return "(valeur masquée)"
	}
	return strconv.Quote(v)
}

// Coolify résout « {{ team.X }} » comme « {{team.X}} » et stocke la valeur telle quelle.
// Deux références qui ne diffèrent que par ces espaces comptent comme égales.
var refSpaces = regexp.MustCompile(`\{\{\s*(\w+)\.([^}\s]+)\s*\}\}`)

func sameValue(a, b string) bool {
	return refSpaces.ReplaceAllString(a, "{{$1.$2}}") == refSpaces.ReplaceAllString(b, "{{$1.$2}}")
}

func envValue(e coolify.Env) string {
	if e.Value.Null {
		return ""
	}
	return e.Value.Value
}

func checkPlacement(d coolify.Destination, cfg Config) error {
	if d.Network == "" || d.Network == forbiddenNetwork {
		return fmt.Errorf("destination %s sur le réseau %q : refusée, le WAF doit être sur le réseau waf du serveur", d.UUID, d.Network)
	}
	if d.ServerUUID != "" && d.ServerUUID != cfg.ServerUUID {
		return fmt.Errorf("destination %s sur le serveur %s, %s attendu", d.UUID, d.ServerUUID, cfg.ServerUUID)
	}
	return nil
}

func checkDestination(d coolify.Destination, cfg Config) error {
	if err := checkPlacement(d, cfg); err != nil {
		return err
	}
	if d.UUID != cfg.DestinationUUID {
		return fmt.Errorf("destination %s attendue, %s trouvée ; provision ne déplace pas une app", cfg.DestinationUUID, d.UUID)
	}
	return nil
}

// checkAppDestination contrôle chaque destination de l'app : une destination
// additionnelle ferait tourner une copie du WAF hors de la destination voulue.
func checkAppDestination(ctx context.Context, api API, uuid string, cfg Config) error {
	ds, err := api.ApplicationDestinations(ctx, uuid)
	if err != nil {
		return err
	}
	primary := 0
	for _, d := range ds {
		if !d.IsPrimary {
			if err := checkPlacement(d, cfg); err != nil {
				return fmt.Errorf("destination additionnelle %s : %w", d.UUID, err)
			}
			return fmt.Errorf("destination additionnelle %s (réseau %q) : refusée en v1, le WAF ne tourne que sur %s", d.UUID, d.Network, cfg.DestinationUUID)
		}
		if err := checkDestination(d, cfg); err != nil {
			return err
		}
		primary++
	}
	if primary != 1 {
		return fmt.Errorf("%d destination(s) principale(s), une attendue", primary)
	}
	return nil
}

var reTeamRef = regexp.MustCompile(`\{\{\s*team\.([A-Za-z0-9_]+)\s*\}\}`)

// Compute lit Coolify et calcule le plan. Il n'écrit rien.
func Compute(ctx context.Context, api API, cfg Config, apps []inventory.App) (*Plan, error) {
	dest, err := api.GetDestination(ctx, cfg.DestinationUUID)
	if err != nil {
		return nil, err
	}
	if err := checkDestination(dest, cfg); err != nil {
		return nil, err
	}
	ghs, err := api.ListGithubApps(ctx)
	if err != nil {
		return nil, err
	}
	p := &Plan{}
	for _, g := range ghs {
		if g.UUID == cfg.GithubAppUUID {
			p.githubAppID = g.ID
		}
	}
	if p.githubAppID == 0 {
		return nil, fmt.Errorf("App GitHub %s introuvable pour ce jeton", cfg.GithubAppUUID)
	}
	teamList, err := api.ListTeamEnvs(ctx)
	if err != nil {
		return nil, err
	}
	vars := sharedVars{team: map[string]coolify.SharedEnv{}}
	for _, e := range teamList {
		vars.team[e.Key] = e
	}
	scope, key := baseRef(cfg)
	if scope == scopeServer {
		srvList, err := api.ListServerEnvs(ctx, cfg.ServerUUID)
		if err != nil {
			return nil, err
		}
		vars.server = map[string]coolify.SharedEnv{}
		for _, e := range srvList {
			vars.server[e.Key] = e
		}
	}
	if key == "" {
		for _, m := range reTeamRef.FindAllStringSubmatch(cfg.BaseRef, -1) {
			if st := sharedState(vars.team, m[1]); !st.filled() {
				p.Notes = append(p.Notes, st.opsAction(m[1])+", puis relancer provision ; sans elle, tout build échoue")
			}
		}
	}
	// cloudflare.EdgeSecret et cloudflare.SecretKey servent aussi à edge proxy :
	// même variable d'équipe, même format. Elles restent dans le paquet
	// cloudflare, qui les a introduites.
	secrets := map[string]cloudflare.Secret{}
	gen := map[string]bool{}
	for _, app := range apps {
		if app.Edge == "" {
			continue
		}
		secrets[app.Name] = cloudflare.EdgeSecret(vars.team, app)
		if k := cloudflare.SecretKey(app); secrets[app.Name].Defaut == cloudflare.SecretAbsente {
			// La variable sera créée avant les variables de l'app : le plan les pose
			// comme si elle était déjà remplie. Cette valeur ne sort jamais.
			gen[app.Name] = true
			vars.team[k] = coolify.SharedEnv{Key: k, Value: coolify.Str{Set: true, Value: "(générée par --apply)"}}
		}
	}
	list, err := api.ListApplications(ctx)
	if err != nil {
		return nil, err
	}
	all := cfg.Inventory
	if all == nil {
		all = apps
	}
	expected := cloudflare.Expected(all)
	zones := map[string]cloudflare.ZoneState{}
	for _, app := range apps {
		ap, err := computeApp(ctx, api, cfg, app, list, vars, p.githubAppID)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", ResourceName(app, cfg.VM), err)
		}
		if err := planSecret(&ap, secrets[app.Name], gen[app.Name]); err != nil {
			return nil, fmt.Errorf("%s : %w", ResourceName(app, cfg.VM), err)
		}
		if err := planEdge(ctx, cfg.Cloudflare, p, &ap, secrets[app.Name], gen[app.Name], zones, expected); err != nil {
			return nil, fmt.Errorf("%s : %w", ResourceName(app, cfg.VM), err)
		}
		p.Apps = append(p.Apps, ap)
	}
	return p, nil
}

const noCloudflare = "règles Cloudflare non vérifiées : " + cloudflare.TokenEnv + " absent"

// noteProxy : note de plan d'une app en edge proxy, sans geste bloquant. Le
// secret ne vit que dans Coolify ; ops le remet à la startup pour son proxy.
const noteProxy = "edge proxy : %s à transmettre à la startup pour l'en-tête X-Ademe-Edge de son proxy, par un canal sûr, jamais dans un dépôt"

// planSecret prévoit EDGE_SECRET_<APP> pour toute app en edge, cloudflare ou
// proxy : créée par --apply si elle manque, avec la valeur littérale de
// WAF_EDGE_SECRET en place s'il y en a une, sinon tirée au hasard.
func planSecret(ap *AppPlan, s cloudflare.Secret, gen bool) error {
	app := ap.App
	if app.Edge == "" {
		return nil
	}
	key := cloudflare.SecretKey(app)
	ap.GenSecret = gen
	if s.Defaut == "" {
		ap.secret = s.Value
	}
	poseur := "de la règle Cloudflare"
	if app.Edge == render.EdgeProxy {
		poseur = "du proxy de la startup"
	}
	if gen {
		if len(ap.twinUnreadable) > 0 {
			return fmt.Errorf("WAF_EDGE_SECRET de %s illisible : le jeton doit avoir read:sensitive", strings.Join(ap.twinUnreadable, ", "))
		}
		lits := map[string]bool{}
		for _, l := range append([]string{ap.literal}, ap.twinLiterals...) {
			if l != "" {
				lits[l] = true
			}
		}
		switch {
		case len(lits) > 1:
			return fmt.Errorf("WAF_EDGE_SECRET littéraux différents entre l'app et ses jumeaux : créer %s à la main avec la valeur %s", key, poseur)
		case len(lits) == 1:
			// Les WAF en service et une règle ou un proxy posés à la main portent
			// déjà cette valeur : une valeur neuve les désapparierait.
			for l := range lits {
				ap.Adopt, ap.secret = true, l
			}
		}
	}
	if app.Edge == render.EdgeProxy {
		ap.Notes = append(ap.Notes, fmt.Sprintf(noteProxy, key))
		if !gen && s.Defaut == cloudflare.SecretHorsFormat {
			ap.Notes = append(ap.Notes, fmt.Sprintf("action ops : remplacer %s, wafgen run refuse de démarrer avec WAF_EDGE=%s et ce secret", key, render.EdgeProxy))
		}
	}
	return nil
}

// planEdge prévoit les règles d'une app en edge cloudflare, une fois son secret
// prévu par planSecret. La règle n'est posée que pour une telle app en
// service : une autre n'a pas le WAF sur son chemin, son origine recevrait le
// secret. Elle s'ajoute ou se modifie seule, sans réécrire la phase. Une app en
// edge proxy n'a ni règle ni zone.
func planEdge(ctx context.Context, cf cloudflare.API, p *Plan, ap *AppPlan, s cloudflare.Secret, gen bool, zones map[string]cloudflare.ZoneState, expected map[string]map[string]bool) error {
	app := ap.App
	if app.Edge != render.EdgeCloudflare {
		return nil
	}
	key := cloudflare.SecretKey(app)
	switch {
	case len(app.EdgeZones) == 0:
		ap.Notes = append(ap.Notes, fmt.Sprintf("règle Cloudflare hors de provision, edge_zones absent de l'inventaire : la poser à la main avec la valeur de %s", key))
		return nil
	case !gen && s.Defaut != "":
		ap.Notes = append(ap.Notes, fmt.Sprintf("%s %s : règles Cloudflare non posées", key, s.Defaut))
		if s.Defaut == cloudflare.SecretHorsFormat {
			ap.Notes = append(ap.Notes, fmt.Sprintf("action ops : remplacer %s, wafgen run refuse de démarrer avec WAF_EDGE=cloudflare et ce secret", key))
		}
		return nil
	case cf == nil:
		if !slices.Contains(p.Notes, noCloudflare) {
			p.Notes = append(p.Notes, noCloudflare)
		}
		return nil
	}
	if !app.Live {
		ap.Notes = append(ap.Notes, cloudflare.NotLive)
	}
	for _, w := range cloudflare.Wants(app, ap.secret) {
		st, ok := zones[w.Zone]
		if !ok {
			var err error
			if st, err = cloudflare.ReadZone(ctx, cf, w.Zone); err != nil {
				return fmt.Errorf("zone Cloudflare %s : %w", w.Zone, err)
			}
			zones[w.Zone] = st
			for _, id := range st.Foreign(expected[w.Zone]) {
				p.Notes = append(p.Notes, fmt.Sprintf("action ops : retirer de la zone %s la règle %s, qui touche %s hors des règles attendues", w.Zone, id, cloudflare.Header))
			}
		}
		if !app.Live {
			continue
		}
		cur, err := st.Managed(w.Ref())
		if err != nil {
			return err
		}
		expr, err := w.Expression()
		if err != nil {
			return err
		}
		rp := RulePlan{Zone: w.Zone, Ref: w.Ref(), Expression: expr, zoneID: st.Zone.ID, want: w}
		if st.Ruleset != nil {
			rp.rulesetID = st.Ruleset.ID
		}
		if cur == nil {
			rp.Create, rp.NewSet = true, st.Ruleset == nil
		} else {
			rp.ruleID = cur.ID
			rp.Ecarts = cloudflare.Diff(*cur, w, !gen || ap.Adopt)
			if gen && !ap.Adopt {
				rp.Ecarts = append(rp.Ecarts, "valeur de "+cloudflare.Header+" remplacée par le secret généré")
			}
			if len(rp.Ecarts) == 0 {
				continue
			}
		}
		ap.Rules = append(ap.Rules, rp)
	}
	return nil
}

// orphan dit si la valeur renvoie à une variable d'équipe absente : Coolify
// laisse alors « {{ » dans la valeur et wafgen run refuse de démarrer.
func orphan(v string, team map[string]coolify.SharedEnv) bool {
	for _, m := range reTeamRef.FindAllStringSubmatch(v, -1) {
		if _, ok := team[m[1]]; !ok {
			return true
		}
	}
	return false
}

func computeApp(ctx context.Context, api API, cfg Config, app inventory.App, list []coolify.AppSummary, vars sharedVars, ghID int64) (AppPlan, error) {
	ap := AppPlan{App: app, Name: ResourceName(app, cfg.VM)}
	twins := map[string]bool{}
	for _, v := range cfg.OtherVMs {
		twins[ResourceName(app, v)] = true
	}
	for _, a := range list {
		if a.Name == ap.Name {
			if ap.UUID != "" {
				return ap, fmt.Errorf("plusieurs apps Coolify portent ce nom")
			}
			ap.UUID = a.UUID
		}
		if twins[a.Name] {
			if err := checkTwin(ctx, api, a, cfg); err != nil {
				return ap, err
			}
			if app.Edge != "" {
				if err := readTwinSecret(ctx, api, &ap, a); err != nil {
					return ap, err
				}
			}
			ap.Twins = append(ap.Twins, a.Name)
			if ap.twinUUIDs == nil {
				ap.twinUUIDs = map[string]bool{}
			}
			ap.twinUUIDs[a.UUID] = true
		}
	}
	current := map[string]coolify.Env{}
	if ap.UUID == "" {
		ap.Create = true
		for _, f := range wantFields(app) {
			ap.Fields = append(ap.Fields, Change{f.key, "", show(f.want)})
		}
		ap.Fields = append(ap.Fields, Change{"source", "", fmt.Sprintf("GithubApp #%d", ghID)})
	} else {
		if err := checkAppDestination(ctx, api, ap.UUID, cfg); err != nil {
			return ap, err
		}
		cur, err := api.GetApplication(ctx, ap.UUID)
		if err != nil {
			return ap, err
		}
		ap.Fields, ap.patch = fieldChanges(cur, app, ghID)
		envs, err := api.ListApplicationEnvs(ctx, ap.UUID)
		if err != nil {
			return ap, err
		}
		for _, e := range envs {
			if e.IsPreview {
				continue
			}
			if _, dup := current[e.Key]; dup {
				return ap, fmt.Errorf("variable %s en double", e.Key)
			}
			current[e.Key] = e
		}
		if v := envValue(current["WAF_EDGE_SECRET"]); cloudflare.ValidSecret(v) {
			ap.literal = v
		}
	}

	wanted := map[string]bool{}
	heldBy := map[string]string{}
	for _, w := range wantEnvs(app, cfg) {
		wanted[w.key] = true
		write := coolify.EnvWrite{Key: w.key, IsBuildtime: w.buildtime, IsRuntime: !w.buildtime}
		value := w.value
		var st shared
		if w.shared != "" {
			st = vars.state(w.scope, w.shared)
		}
		e, ok := current[w.key]
		if ok && !e.Value.Set {
			return ap, fmt.Errorf("valeur de %s illisible : le jeton doit avoir read:sensitive", w.key)
		}
		old := envValue(e)
		if w.omitEmpty && value == "" && strings.TrimSpace(old) == "" {
			continue
		}
		if k := heldBy[w.key]; k != "" {
			ap.Notes = append(ap.Notes, fmt.Sprintf("%s retenue tant que %s n'est pas remplie", w.key, k))
			continue
		}
		valueOK := ok && sameValue(old, value)
		refInPlace := valueOK
		gateIdle := w.gates != "" && strings.TrimSpace(envValue(current[w.gates])) == ""
		would, does := w.failure(gateIdle)
		// Une référence ne se pose que si sa clé d'équipe est utilisable : une
		// optionnelle si elle existe, une requise si elle est en plus remplie.
		refOK := w.shared == "" || st.exists && (!w.required || st.filled())
		literal := ok && strings.TrimSpace(old) != "" && !strings.Contains(old, "{{")
		literalKept := false
		if ok && !valueOK && w.shared != "" && literal {
			// Une valeur littérale en service ne cède la place à la référence que si
			// la variable partagée est remplie : sinon l'app perdrait sa valeur.
			if st.known && !st.empty {
				ap.Notes = append(ap.Notes, fmt.Sprintf("%s : valeur littérale remplacée par %s, remplie", w.key, value))
			} else {
				ap.Notes = append(ap.Notes, fmt.Sprintf("%s : valeur littérale %s conservée, %s étant %s", w.key, showEnv(w.key, old), w.shared, st.state()))
				valueOK, literalKept = true, true
			}
		}
		if w.shared != "" && ok && !st.exists && orphan(old, vars.team) {
			if !w.required {
				// Vidée par le bulk plutôt que supprimée : le jeton SecOps n'a pas
				// l'ability delete. Coolify stocke null, que wafgen run lit comme absente.
				empty := ""
				ap.Envs = append(ap.Envs, EnvChange{Key: w.key, Old: showEnv(w.key, old), New: strconv.Quote(empty),
					Write: coolify.EnvWrite{Key: w.key, Value: &empty, IsRuntime: true}})
				ap.Notes = append(ap.Notes, fmt.Sprintf("%s : référence orpheline, %s ; vidée, %s étant absente", w.key, would, w.shared))
				continue
			}
			ap.Notes = append(ap.Notes, fmt.Sprintf("%s : référence orpheline, %s", w.key, would))
		}
		if w.required {
			switch {
			case !st.filled() && literalKept:
				ap.Notes = append(ap.Notes, st.opsAction(w.shared)+", puis relancer provision pour remplacer la valeur littérale")
			case !st.filled() && !ok:
				ap.Notes = append(ap.Notes, fmt.Sprintf("%s, puis relancer provision ; d'ici là %s n'est pas posée et %s", st.opsAction(w.shared), w.key, does))
			case !st.filled() && refInPlace && !gateIdle:
				ap.Notes = append(ap.Notes, st.opsAction(w.shared)+", puis redéployer l'app")
			case !st.filled():
				ap.Notes = append(ap.Notes, st.opsAction(w.shared)+", puis relancer provision")
			case !st.known:
				ap.Notes = append(ap.Notes, st.unreadable(w.shared))
			}
		}
		if gateIdle && !literalKept && !st.filled() {
			heldBy[w.gates] = w.shared
		}
		if !refOK && !valueOK {
			if !ok {
				continue
			}
			// Une référence inutilisable n'est pas posée : la valeur en place reste.
			valueOK = true
		}
		if !ok {
			write.Value = &value
			ap.Envs = append(ap.Envs, EnvChange{Key: w.key, Old: "(absente)", New: showEnv(w.key, value), Write: write})
			continue
		}
		flagsOK := e.IsBuildtime == write.IsBuildtime && e.IsRuntime == write.IsRuntime
		if valueOK && flagsOK {
			continue
		}
		oldS := showEnv(w.key, old)
		newS := oldS
		if !valueOK {
			write.Value = &value
			newS = showEnv(w.key, value)
			if w.key == "WAF_BASE" && strings.TrimSpace(old) != "" {
				ap.Notes = append(ap.Notes, fmt.Sprintf("WAF_BASE : la base des apps de la VM %s passe de %s à %s au prochain build", cfg.VM, old, value))
			}
		}
		if !flagsOK {
			oldS += fmt.Sprintf(" build=%t runtime=%t", e.IsBuildtime, e.IsRuntime)
			newS += fmt.Sprintf(" build=%t runtime=%t", write.IsBuildtime, write.IsRuntime)
		}
		ap.Envs = append(ap.Envs, EnvChange{Key: w.key, Old: oldS, New: newS, Write: write})
	}
	if len(ap.Twins) > 0 {
		if _, ok := ap.patch["domains"]; ap.Create || ok {
			ap.Notes = append(ap.Notes, fmt.Sprintf("jumeau %s sur un autre serveur : force_domain_override si Coolify ne signale de conflit de domaine qu'avec lui", strings.Join(ap.Twins, ", ")))
		}
	}
	var extra []string
	for k := range current {
		if !wanted[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		ap.Notes = append(ap.Notes, fmt.Sprintf("variable hors liste conservée : %s", k))
	}
	return ap, nil
}

func readTwinSecret(ctx context.Context, api API, ap *AppPlan, twin coolify.AppSummary) error {
	envs, err := api.ListApplicationEnvs(ctx, twin.UUID)
	if err != nil {
		return err
	}
	for _, e := range envs {
		if e.IsPreview || e.Key != "WAF_EDGE_SECRET" {
			continue
		}
		if !e.Value.Set {
			ap.twinUnreadable = append(ap.twinUnreadable, twin.Name)
		} else if v := envValue(e); cloudflare.ValidSecret(v) {
			ap.twinLiterals = append(ap.twinLiterals, v)
		}
	}
	return nil
}

// checkTwin refuse un jumeau sur le serveur visé : Coolify contrôle les
// domaines pour toute l'équipe, et force_domain_override ne se justifie que
// d'un serveur à l'autre. Il rattrape un WAF_OPS_VM qui ne correspond pas au
// serveur de WAF_OPS_SERVER_UUID.
func checkTwin(ctx context.Context, api API, twin coolify.AppSummary, cfg Config) error {
	ds, err := api.ApplicationDestinations(ctx, twin.UUID)
	if err != nil {
		return err
	}
	if len(ds) == 0 {
		return fmt.Errorf("jumeau %s sans destination lisible", twin.Name)
	}
	for _, d := range ds {
		if d.ServerUUID == "" {
			return fmt.Errorf("jumeau %s : serveur de la destination %s illisible", twin.Name, d.UUID)
		}
		if d.ServerUUID == cfg.ServerUUID {
			return fmt.Errorf("jumeau %s sur le serveur %s, celui de WAF_OPS_SERVER_UUID : WAF_OPS_VM=%s ne correspond pas à ce serveur", twin.Name, cfg.ServerUUID, cfg.VM)
		}
	}
	return nil
}

// onlyTwins dit si err est un 409 dont chaque conflit de domaine désigne un
// jumeau de l'app. Un conflit avec une autre ressource, avec l'instance ou avec
// une ressource que le jeton ne voit pas (uuid null) garde le refus de Coolify.
func (a *AppPlan) onlyTwins(err error) bool {
	var he *coolify.HTTPError
	if len(a.twinUUIDs) == 0 || !errors.As(err, &he) || he.Status != http.StatusConflict || len(he.Conflicts) == 0 {
		return false
	}
	for _, c := range he.Conflicts {
		if c.ResourceUUID == nil || !a.twinUUIDs[*c.ResourceUUID] {
			return false
		}
	}
	return true
}

func conflictErr(err error) error {
	var he *coolify.HTTPError
	if !errors.As(err, &he) || len(he.Conflicts) == 0 {
		return err
	}
	l := make([]string, 0, len(he.Conflicts))
	for _, c := range he.Conflicts {
		l = append(l, fmt.Sprintf("%s par %s (%s)", c.Domain, c.ResourceName, c.ResourceType))
	}
	return fmt.Errorf("domaines déjà portés dans l'équipe hors des jumeaux de l'app : %s : %w", strings.Join(l, ", "), err)
}

// ---------- application

func createBody(ap *AppPlan, cfg Config) map[string]any {
	b := map[string]any{
		"project_uuid":        cfg.ProjectUUID,
		"environment_name":    cfg.Environment,
		"server_uuid":         cfg.ServerUUID,
		"destination_uuid":    cfg.DestinationUUID,
		"github_app_uuid":     cfg.GithubAppUUID,
		"name":                ap.Name,
		"autogenerate_domain": false,
		"instant_deploy":      false,
		"tags":                []string{"waf", "waf-" + cfg.VM, "waf-app-" + ap.App.Name},
	}
	for _, f := range wantFields(ap.App) {
		if f.want != nil {
			b[f.key] = f.want
		}
	}
	return b
}

func withGithubApp(patch map[string]any, cfg Config) map[string]any {
	if _, ok := patch["github_app_uuid"]; ok {
		patch["github_app_uuid"] = cfg.GithubAppUUID
	}
	return patch
}

// newSecret tire 32 octets, 43 caractères dans [A-Za-z0-9_-] que wafgen run accepte.
func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(b)
	if !cloudflare.ValidSecret(s) {
		return "", fmt.Errorf("secret généré hors format")
	}
	return s, nil
}

// Apply écrit le plan, app par app : EDGE_SECRET_<APP> si elle manque, seule
// variable partagée que provision crée ; l'app et ses variables ; puis ses
// règles Cloudflare. Il ne déclenche aucun déploiement.
func Apply(ctx context.Context, api API, cfg Config, p *Plan) error {
	created := map[string]string{}
	for i := range p.Apps {
		ap := &p.Apps[i]
		if ap.GenSecret {
			s, err := ap.secret, error(nil)
			if !ap.Adopt {
				s, err = newSecret()
			}
			if err != nil {
				return fmt.Errorf("%s : %w", ap.Name, err)
			}
			key := cloudflare.SecretKey(ap.App)
			err = api.CreateTeamEnv(ctx, coolify.SharedEnvWrite{Key: key, Value: s,
				Comment: "Secret d'edge du WAF de " + ap.App.Name + " (IDR-0039), généré par wafgen provision"})
			var he *coolify.HTTPError
			if errors.As(err, &he) && he.Status == http.StatusForbidden {
				return fmt.Errorf("%s : création de %s : %w ; Coolify n'autorise la création qu'à un admin de l'équipe", ap.Name, key, err)
			}
			if err != nil {
				return fmt.Errorf("%s : création de %s : %w", ap.Name, key, err)
			}
			ap.secret = s
		}
		if ap.Changed() {
			if err := applyApp(ctx, api, cfg, p, ap); err != nil {
				return err
			}
		}
		for _, r := range ap.Rules {
			if err := applyRule(ctx, cfg.Cloudflare, ap, r, created); err != nil {
				return fmt.Errorf("%s : règle Cloudflare %s, zone %s : %w", ap.Name, r.Ref, r.Zone, err)
			}
		}
	}
	return nil
}

// applyRule pose une règle. created garde le ruleset créé plus tôt dans ce
// passage pour une zone partagée par deux apps.
func applyRule(ctx context.Context, cf cloudflare.API, ap *AppPlan, r RulePlan, created map[string]string) error {
	if cf == nil {
		return fmt.Errorf("%s absent", cloudflare.TokenEnv)
	}
	w := r.want
	w.Secret = ap.secret
	rulesetID := r.rulesetID
	if rulesetID == "" {
		rulesetID = created[r.zoneID]
	}
	var rs *cloudflare.Ruleset
	var err error
	switch {
	case r.ruleID != "":
		rs, err = cf.UpdateRule(ctx, r.zoneID, rulesetID, r.ruleID, w)
	case rulesetID != "":
		rs, err = cf.AddRule(ctx, r.zoneID, rulesetID, w)
	default:
		rs, err = cf.CreateEntrypoint(ctx, r.zoneID, w)
	}
	if err != nil {
		return err
	}
	created[r.zoneID] = rs.ID
	return nil
}

func applyApp(ctx context.Context, api API, cfg Config, p *Plan, ap *AppPlan) error {
	if ap.Create {
		// Coolify contrôle les domaines avant toute écriture : le second essai
		// ne double rien.
		body := createBody(ap, cfg)
		uuid, err := api.CreateApplication(ctx, body)
		if err != nil && ap.onlyTwins(err) {
			body["force_domain_override"] = true
			uuid, err = api.CreateApplication(ctx, body)
		}
		if err != nil {
			return fmt.Errorf("%s : %w", ap.Name, conflictErr(err))
		}
		ap.UUID = uuid
		if err := checkAppDestination(ctx, api, uuid, cfg); err != nil {
			return fmt.Errorf("%s créée, mais %w ; rien d'autre n'est écrit sur cette app", ap.Name, err)
		}
		cur, err := api.GetApplication(ctx, uuid)
		if err != nil {
			return fmt.Errorf("%s : %w", ap.Name, err)
		}
		_, ap.patch = fieldChanges(cur, ap.App, p.githubAppID)
	}
	if len(ap.patch) > 0 {
		patch := withGithubApp(ap.patch, cfg)
		err := api.UpdateApplication(ctx, ap.UUID, patch)
		if _, dom := patch["domains"]; err != nil && dom && ap.onlyTwins(err) {
			patch["force_domain_override"] = true
			err = api.UpdateApplication(ctx, ap.UUID, patch)
		}
		if err != nil {
			return fmt.Errorf("%s : %w", ap.Name, conflictErr(err))
		}
	}
	var ws []coolify.EnvWrite
	for _, e := range ap.Envs {
		ws = append(ws, e.Write)
	}
	if len(ws) > 0 {
		if err := api.UpsertApplicationEnvs(ctx, ap.UUID, ws); err != nil {
			return fmt.Errorf("%s : %w", ap.Name, err)
		}
	}
	return nil
}

// ---------- affichage

func Print(w io.Writer, p *Plan) {
	for _, n := range p.Notes {
		fmt.Fprintf(w, "! %s\n", n)
	}
	for i := range p.Apps {
		a := &p.Apps[i]
		switch {
		case a.Create:
			fmt.Fprintf(w, "\n%s : création\n", a.Name)
			for _, c := range a.Fields {
				fmt.Fprintf(w, "  %s = %s\n", c.Key, c.New)
			}
		case a.pending():
			fmt.Fprintf(w, "\n%s (%s) : mise à jour\n", a.Name, a.UUID)
			for _, c := range a.Fields {
				fmt.Fprintf(w, "  ~ %s : %s -> %s\n", c.Key, c.Old, c.New)
			}
		default:
			fmt.Fprintf(w, "\n%s (%s) : conforme\n", a.Name, a.UUID)
		}
		for _, e := range a.Envs {
			if e.Old == "(absente)" {
				fmt.Fprintf(w, "  + env %s = %s\n", e.Key, e.New)
			} else {
				fmt.Fprintf(w, "  ~ env %s : %s -> %s\n", e.Key, e.Old, e.New)
			}
		}
		key := cloudflare.SecretKey(a.App)
		switch {
		case a.Adopt:
			fmt.Fprintf(w, "  + variable d'équipe %s = (valeur littérale de WAF_EDGE_SECRET reprise, masquée)\n", key)
		case a.GenSecret:
			fmt.Fprintf(w, "  + variable d'équipe %s = (générée, valeur masquée)\n", key)
		}
		for _, r := range a.Rules {
			switch {
			case r.Create && r.NewSet:
				fmt.Fprintf(w, "  + règle Cloudflare %s, zone %s, dans un ruleset %s à créer : %s, %s = %s\n", r.Ref, r.Zone, cloudflare.Phase, r.Expression, cloudflare.Header, key)
			case r.Create:
				fmt.Fprintf(w, "  + règle Cloudflare %s, zone %s : %s, %s = %s\n", r.Ref, r.Zone, r.Expression, cloudflare.Header, key)
			default:
				fmt.Fprintf(w, "  ~ règle Cloudflare %s, zone %s : %s\n", r.Ref, r.Zone, strings.Join(r.Ecarts, " ; "))
			}
		}
		for _, n := range a.Notes {
			fmt.Fprintf(w, "  ! %s\n", n)
		}
		switch {
		case a.Create:
			fmt.Fprintf(w, "  ! premier déploiement à lancer depuis Coolify une fois les actions ops faites : provision ne déploie pas\n")
		case a.Changed() || a.GenSecret:
			fmt.Fprintf(w, "  ! redéploiement nécessaire après --apply : provision ne déploie pas\n")
		}
	}
	fmt.Fprintf(w, "\n%d changement(s) prévu(s)\n", p.Changes())
}

// Run calcule le plan, l'affiche et, avec apply, l'écrit puis vérifie qu'un
// second calcul est vide.
func Run(ctx context.Context, api API, cfg Config, apps []inventory.App, apply bool, w io.Writer) error {
	p, err := Compute(ctx, api, cfg, apps)
	if err != nil {
		return err
	}
	Print(w, p)
	if p.Changes() == 0 {
		return nil
	}
	if !apply {
		fmt.Fprintln(w, "plan seul : relancer avec --apply pour écrire")
		return nil
	}
	if err := Apply(ctx, api, cfg, p); err != nil {
		return err
	}
	again, err := Compute(ctx, api, cfg, apps)
	if err != nil {
		return fmt.Errorf("second calcul : %w", err)
	}
	if again.Changes() > 0 {
		fmt.Fprintln(w, "\nsecond calcul :")
		Print(w, again)
		return fmt.Errorf("idempotence : le second calcul prévoit encore %d changement(s)", again.Changes())
	}
	fmt.Fprintln(w, "\nécritures faites ; idempotence vérifiée : le second calcul ne prévoit aucun changement")
	return nil
}
