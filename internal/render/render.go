// Package render produit la conf d'un WAF : texte directives de Coraza,
// ops.conf, override.conf, conf Caddy JSON et fichier de mode.
// Aucune valeur venue d'un fichier du tenant n'est concaténée dans un texte que
// Caddy interprète : la conf Caddy est sérialisée par encoding/json.
package render

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/tenant"
)

type Uninspected struct {
	Method string
	Path   string
	Prefix bool
	Max    int64
}

type Input struct {
	Etc            string
	State          string
	Tenant         string
	Hosts          []string
	Canonical      string
	Edge           string
	HostHeader     string
	Platform       string
	Upstream       string
	CRSPlugins     []string
	Revision       string
	Base           string
	WAF            *tenant.Config
	TenantFiles    map[string]bool
	DetectionUntil time.Time
	ForceUntil     time.Time
	Uninspected    []Uninspected
	Now            time.Time
}

const BodyLimit = 13107200

func (in *Input) tenantFile(name string) string {
	return filepath.Join(in.Etc, "tenant", "coraza", name)
}

func (in *Input) plugins(kind string) []string {
	var out []string
	for _, p := range in.CRSPlugins {
		pat := filepath.Join(in.Etc, "plugins", p, "plugins", "*-"+kind+".conf")
		if m, _ := filepath.Glob(pat); len(m) > 0 {
			out = append(out, "Include "+pat)
		}
	}
	return out
}

// Directives renvoie le texte passé à coraza_waf, dans l'ordre de la section 5.7.
func Directives(in *Input) string {
	l := []string{
		fmt.Sprintf("# wafgen tenant=%s rev=%s", in.Tenant, in.Revision),
		"Include " + filepath.Join(in.Etc, "coraza/coraza.conf-recommended"),
		"Include " + filepath.Join(in.Etc, "coraza/10-moteur.conf"),
		"Include " + filepath.Join(in.Etc, "crs/crs-setup.conf.example"),
	}
	l = append(l, in.plugins("config")...)
	if in.TenantFiles["config.conf"] {
		l = append(l, "Include "+in.tenantFile("config.conf"))
	}
	l = append(l,
		"Include "+filepath.Join(in.Etc, "coraza/20-planchers.conf"),
		"Include "+filepath.Join(in.State, "ops.conf"),
	)
	l = append(l, in.plugins("before")...)
	if in.TenantFiles["before.conf"] {
		l = append(l, "Include "+in.tenantFile("before.conf"))
	}
	l = append(l, "Include "+filepath.Join(in.Etc, "crs/rules/*.conf"))
	l = append(l, in.plugins("after")...)
	if in.TenantFiles["after.conf"] {
		l = append(l, "Include "+in.tenantFile("after.conf"))
	}
	l = append(l,
		"Include "+filepath.Join(in.Etc, "coraza/90-garde-fous.conf"),
		"Include "+filepath.Join(in.State, "override.conf"),
	)
	return strings.Join(l, "\n") + "\n"
}

// OpsConf traduit les variables ops : détection forcée, fenêtre de détection et
// chemins non inspectés. Chargé avant les règles du tenant et la CRS, il passe en
// détection seule toutes les règles de phase 1 qui suivent ; 10050, chargée avant,
// continue de bloquer les chemins non canoniques.
func OpsConf(in *Input) string {
	var b strings.Builder
	b.WriteString("# GÉNÉRÉ par wafgen run depuis les variables ops, ne pas éditer.\n")
	if !in.ForceUntil.IsZero() && in.ForceUntil.After(in.Now) {
		fmt.Fprintf(&b, "SecRule TIME_EPOCH \"@lt %d\" \"id:15201,phase:1,pass,nolog,t:none,ctl:ruleEngine=DetectionOnly\"\n", in.ForceUntil.Unix())
	}
	if !in.DetectionUntil.IsZero() && in.DetectionUntil.After(in.Now) {
		fmt.Fprintf(&b, "SecRule TIME_EPOCH \"@lt %d\" \"id:15001,phase:1,pass,nolog,t:none,ctl:ruleEngine=DetectionOnly\"\n", in.DetectionUntil.Unix())
	}
	for i, u := range in.Uninspected {
		op := "@streq"
		if u.Prefix {
			op = "@beginsWith"
		}
		fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:1,pass,nolog,t:none,t:lowercase,chain\"\n", op, strings.ToLower(u.Path), 15101+i)
		fmt.Fprintf(&b, "SecRule REQUEST_METHOD \"@streq %s\" \"t:none,ctl:requestBodyAccess=Off\"\n", u.Method)
	}
	return b.String()
}

// OverrideConf reste vide : la détection forcée vit dans ops.conf pour précéder
// les règles de phase 1 du tenant et de la CRS. Le fichier garde sa place en fin
// de chargement pour une surcharge ops future.
func OverrideConf(in *Input) string {
	return "# GÉNÉRÉ par wafgen run, ne pas éditer.\n"
}

func Mode(in *Input) (mode string, until time.Time) {
	switch {
	case !in.ForceUntil.IsZero() && in.ForceUntil.After(in.Now):
		return "force", in.ForceUntil
	case !in.DetectionUntil.IsZero() && in.DetectionUntil.After(in.Now):
		return "detection", in.DetectionUntil
	}
	return "block", time.Time{}
}

func ModeProm(in *Input) string {
	mode, until := Mode(in)
	u := ""
	if !until.IsZero() {
		u = until.UTC().Format(time.RFC3339)
	}
	esc := func(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) }
	return fmt.Sprintf("# HELP waf_tenant_mode Mode du WAF de l'app (block, detection, force).\n# TYPE waf_tenant_mode gauge\nwaf_tenant_mode{tenant=\"%s\",mode=\"%s\",until=\"%s\"} 1\n# HELP waf_tenant_info Révision des règles et digest de la base servis.\n# TYPE waf_tenant_info gauge\nwaf_tenant_info{tenant=\"%s\",revision=\"%s\",base=\"%s\"} 1\n",
		esc(in.Tenant), mode, u, esc(in.Tenant), esc(in.Revision), esc(in.Base))
}

type obj = map[string]any

func windowNS(w string) int64 {
	d, _ := time.ParseDuration(w)
	return int64(d)
}

func pathMatcher(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if strings.HasSuffix(p, "/") {
			p += "*"
		}
		out = append(out, p)
	}
	return out
}

func zoneMatcher(z tenant.Zone) obj {
	m := obj{"path": pathMatcher(z.Paths)}
	if len(z.Methods) > 0 {
		m["method"] = z.Methods
	}
	return m
}

func rateLimit(in *Input) obj {
	zones := obj{}
	var others []any
	for _, z := range in.WAF.RateLimits.Zones {
		zones[in.Tenant+"__"+z.Name] = obj{
			"match":       []any{zoneMatcher(z)},
			"key":         "{http.vars.client_ip}",
			"ipv6_prefix": 64,
			"max_events":  z.Events,
			"window":      windowNS(z.Window),
		}
		others = append(others, zoneMatcher(z))
	}
	def := obj{
		"key":         "{http.vars.client_ip}",
		"ipv6_prefix": 64,
		"max_events":  in.WAF.RateLimits.Default.Events,
		"window":      windowNS(in.WAF.RateLimits.Default.Window),
	}
	if len(others) > 0 {
		def["match"] = []any{obj{"not": others}}
	}
	zones[in.Tenant+"__defaut"] = def
	return obj{"handler": "rate_limit", "rate_limits": zones, "disable_metrics": true}
}

func requestBody(in *Input) []any {
	var routes []any
	var not []any
	for _, u := range in.Uninspected {
		p := u.Path
		if u.Prefix {
			p += "*"
		}
		m := obj{"path": []string{p}, "method": []string{u.Method}}
		not = append(not, m)
		routes = append(routes, obj{
			"match":  []any{m},
			"handle": []any{obj{"handler": "request_body", "max_size": u.Max}},
		})
	}
	def := obj{"handle": []any{obj{"handler": "request_body", "max_size": BodyLimit}}}
	if len(not) > 0 {
		def["match"] = []any{obj{"not": not}}
	}
	return append(routes, def)
}

func reverseProxy(in *Input) (obj, error) {
	u, err := url.Parse(in.Upstream)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("UPSTREAM %q : https://<hôte> attendu, sans chemin", in.Upstream)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	set := obj{
		"X-Forwarded-For":   []string{"{http.vars.client_ip}"},
		"X-Forwarded-Proto": []string{"https"},
	}
	// Retirés pour toute app, edge ou non : une règle Cloudflare ou un proxy de
	// la startup posé avant le passage de l'app en edge n'enverrait pas son
	// secret à l'origine.
	request := obj{"set": set, "delete": []string{"CF-Connecting-IP", "X-Ademe-Edge"}}
	headers := obj{"request": request}
	// set remplace la valeur qu'enverrait un visiteur.
	if h := OriginTokenHeader(in.Platform); h != "" {
		set[h] = []string{"{env.ORIGIN_TOKEN}"}
	}
	// Caddy 2.11 pose Host à l'hôte amont pour toute origine HTTPS
	// (HTTPTransport.RequestHeaderOps) : le Host du visiteur doit être explicite.
	set["Host"] = []string{"{http.request.host}"}
	// Là où la plateforme impose le Host amont, X-Forwarded-Host porte seul le
	// domaine du visiteur : il est posé ici, jamais repris d'un saut précédent.
	// Sans cela, Caddy garderait celui d'un proxy de confiance (trusted_proxies
	// private_ranges du Caddyfile), donc celui que Traefik laisserait passer.
	if HostHeaderImpose(in.Platform) != "" {
		set["X-Forwarded-Host"] = []string{"{http.request.host}"}
	}
	if in.HostHeader == "upstream" {
		set["Host"] = []string{"{http.reverse_proxy.upstream.host}"}
		headers["response"] = obj{"replace": obj{"Location": []any{obj{
			"search_regexp": "^" + regexp.QuoteMeta(strings.TrimSuffix(in.Upstream, "/")),
			"replace":       "",
		}}}}
	}
	return obj{
		"handler":   "reverse_proxy",
		"upstreams": []any{obj{"dial": u.Hostname() + ":" + port}},
		"transport": obj{"protocol": "http", "tls": obj{"server_name": u.Hostname()}},
		"headers":   headers,
	}, nil
}

func otherHosts(in *Input) []string {
	if in.Canonical == "" {
		return nil
	}
	var out []string
	for _, h := range in.Hosts {
		if h != in.Canonical {
			out = append(out, h)
		}
	}
	return out
}

// Valeurs de WAF_EDGE. EdgeCloudflare : la zone Cloudflare de l'app pose le
// secret. EdgeProxy : un reverse proxy opéré par la startup (nginx ou autre)
// pose le secret devant le WAF. Le runtime est le même : mêmes en-têtes, même
// route edgeRoute.
const (
	EdgeCloudflare = "cloudflare"
	EdgeProxy      = "proxy"
)

// ValidEdge dit si edge est une valeur admise de WAF_EDGE : vide, cloudflare
// ou proxy.
func ValidEdge(edge string) bool {
	return edge == "" || edge == EdgeCloudflare || edge == EdgeProxy
}

// PlatformScalewayServerless : endpoint public d'un conteneur Scaleway
// Serverless en privacy « private », appelé avec une clé IAM que sa policy
// limite aux IP des VM WAF (docs/adr/0002-origines-scaleway-serverless.md).
const PlatformScalewayServerless = "scaleway-serverless"

// OriginTokenHeader rend l'en-tête qui porte ORIGIN_TOKEN vers l'origine d'une
// plateforme verrouillée par un jeton, ou "" pour une plateforme verrouillée
// autrement (firewall applicatif de Scalingo).
func OriginTokenHeader(platform string) string {
	switch platform {
	case "koyeb":
		return "X-Ademe-Waf"
	case PlatformScalewayServerless:
		return "X-Auth-Token"
	}
	return ""
}

// HostHeaderImpose rend le host_header qu'une plateforme impose, ou "" si les
// deux valeurs conviennent. Scaleway Serverless route d'après le Host et ne
// connaît que les domaines déclarés sur le conteneur : le domaine du visiteur
// n'y est pas déclaré, il passe dans X-Forwarded-Host.
func HostHeaderImpose(platform string) string {
	if platform == PlatformScalewayServerless {
		return "upstream"
	}
	return ""
}

// edgeIP reconnaît une IPv4 pointée ou une IPv6 sans zone, sous une forme que
// netip.ParseAddr accepte.
var edgeIP = ipPattern()

func ipPattern() string {
	const (
		h     = `[0-9A-Fa-f]{1,4}`
		octet = `(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])`
	)
	v4 := octet + `(?:\.` + octet + `){3}`
	// head(k) : de 0 à k groupes, puis « :: ».
	head := func(k int) string {
		if k == 0 {
			return "::"
		}
		return fmt.Sprintf(`(?:(?:%s:){1,%d}|:):`, h, k)
	}
	tail := func(n int) string {
		switch n {
		case 0:
			return ""
		case 1:
			return h
		}
		return fmt.Sprintf(`%s(?::%s){%d}`, h, h, n-1)
	}
	alts := []string{v4, fmt.Sprintf(`(?:%s:){7}%s`, h, h), fmt.Sprintf(`(?:%s:){6}%s`, h, v4)}
	for n := 0; n <= 7; n++ {
		alts = append(alts, head(7-n)+tail(n))
	}
	for n := 0; n <= 5; n++ {
		t := tail(n)
		if n > 0 {
			t += ":"
		}
		alts = append(alts, head(5-n)+t+v4)
	}
	return "^(?:" + strings.Join(alts, "|") + ")$"
}

// edgeRoute remplace client_ip par CF-Connecting-IP quand X-Ademe-Edge porte
// le secret posé devant le WAF, par la zone Cloudflare de l'app (edge
// cloudflare) ou par le reverse proxy de la startup (edge proxy). Le secret
// reste hors de la conf rendue : Caddy le lit dans l'environnement que wafgen
// run a validé.
func edgeRoute() obj {
	return obj{
		"match": []any{obj{
			"header":        obj{"X-Ademe-Edge": []string{"{env.WAF_EDGE_SECRET}"}},
			"header_regexp": obj{"CF-Connecting-IP": obj{"name": "waf_edge", "pattern": edgeIP}},
		}},
		"handle": []any{obj{"handler": "vars", "client_ip": "{http.regexp.waf_edge.0}"}},
	}
}

// edgeStrip retire X-Ademe-Edge avant Coraza, pour toute app : le secret d'une
// règle Cloudflare ou d'un proxy de la startup posé avant le passage de l'app
// en edge n'atteint ni Coraza ni son audit.
func edgeStrip() obj {
	return obj{"handle": []any{obj{"handler": "headers", "request": obj{"delete": []string{"X-Ademe-Edge"}}}}}
}

// accessLogRoutes sort du log d'accès l'autotest de wafgen run, seul client du
// loopback alors qu'en service le pair est toujours Traefik. Le nonce de
// l'autotest n'est pas un critère, un visiteur peut le poser. Les en-têtes de
// la requête ne sont journalisés que par cette liste blanche, en early pour
// qu'une erreur d'un handler suivant ne les perde pas.
func accessLogRoutes() []any {
	skip := []any{obj{"handler": "vars", "log_skip": true}}
	var appends []any
	for _, h := range []struct{ key, header string }{
		{"user_agent", "User-Agent"},
		{"referer", "Referer"},
		{"content_type", "Content-Type"},
	} {
		appends = append(appends, obj{"handler": "log_append", "key": h.key, "value": "{http.request.header." + h.header + "}", "early": true})
	}
	return []any{
		obj{"match": []any{obj{"remote_ip": obj{"ranges": []string{"127.0.0.0/8", "::1/128"}}}}, "handle": skip},
		obj{"match": []any{obj{"path": []string{"/__waf/healthz"}}}, "handle": skip},
		obj{"handle": appends},
	}
}

// queryMask masque la query et ne touche pas au chemin. Un segment ne garde son
// nom que sous la forme nom=valeur, avec un nom court de caractères de nom et une
// valeur qui ne commence pas par = : un jeton base64 et son padding (?dGVzdA==)
// est masqué en entier. RE2 n'a ni lookbehind ni remplacement conditionnel : la
// première passe consomme le chemin en premier, puis chaque segment depuis son
// début, et pose un marqueur \x01 ; la deuxième retire celui du chemin, la
// troisième remplace les autres.
func queryMask() obj {
	return obj{"filter": "multi_regexp", "operations": []any{
		obj{"regexp": `(^[^?]*(?:\?|$))|([A-Za-z_][A-Za-z0-9_.\[\]-]{0,39}=)[^=&][^&]*|[^&]+`, "value": "${1}${2}\x01"},
		obj{"regexp": `^([^?\x01]*\??)\x01`, "value": "${1}"},
		obj{"regexp": `\x01`, "value": "REDACTED"},
	}}
}

// edgeLogging filtre les logs d'erreur et d'accès de Caddy, qui copient les
// en-têtes de la requête avant le premier handler. Tous les en-têtes sont
// retirés, X-Ademe-Edge compris : un 502 de l'origine journaliserait sinon le
// secret, qu'il vienne de Cloudflare ou du proxy de la startup. Ceux qui
// servent à l'enquête reviennent par accessLogRoutes. Posé pour toute app,
// comme edgeStrip.
func edgeLogging() obj {
	names := []string{"http.log.access", "http.log.error"}
	return obj{"logs": obj{
		"default": obj{"exclude": names},
		"requetes": obj{
			"include": names,
			"encoder": obj{
				"format": "filter",
				"wrap":   obj{"format": "json"},
				"fields": obj{
					"request>headers": obj{"filter": "delete"},
					"resp_headers":    obj{"filter": "delete"},
					"request>uri":     queryMask(),
					"referer":         queryMask(),
				},
			},
		},
	}}
}

// SiteRoute renvoie la route Caddy des hosts de l'app, équivalente au site de la section 5.7.
func SiteRoute(in *Input) (obj, error) {
	if in.Canonical != "" && (!slices.Contains(in.Hosts, in.Canonical) || !reHost.MatchString(in.Canonical)) {
		return nil, fmt.Errorf("WAF_CANONICAL_HOST %q : un des WAF_HOSTS valides attendu", in.Canonical)
	}
	if !ValidEdge(in.Edge) {
		return nil, fmt.Errorf("WAF_EDGE %q : %s ou %s", in.Edge, EdgeCloudflare, EdgeProxy)
	}
	rp, err := reverseProxy(in)
	if err != nil {
		return nil, err
	}
	socle := []any{
		obj{"handler": "headers", "response": obj{"deferred": true, "delete": []string{"Server", "X-Powered-By"}}},
		obj{"handler": "headers", "response": obj{
			"require": obj{"headers": obj{"X-Content-Type-Options": nil}},
			"set":     obj{"X-Content-Type-Options": []string{"nosniff"}},
		}},
		obj{"handler": "headers", "response": obj{
			"require": obj{"headers": obj{"Strict-Transport-Security": nil}},
			"set":     obj{"Strict-Transport-Security": []string{"max-age=31536000"}},
		}},
	}
	var routes []any
	// Même route pour cloudflare et proxy : le JSON rendu est le même, octet
	// pour octet (contrôlé par wafgen check).
	if in.Edge != "" {
		routes = append(routes, edgeRoute())
	}
	routes = append(routes, edgeStrip(), obj{"handle": socle})
	routes = append(routes, requestBody(in)...)
	routes = append(routes, obj{
		"match":  []any{obj{"header": obj{"X-Forwarded-Proto": []string{"http"}}}},
		"handle": []any{obj{"handler": "static_response", "status_code": 301, "headers": obj{"Location": []string{"https://{http.request.host}{http.request.uri}"}}}},
	})
	inner := []any{
		obj{"match": []any{obj{"path": []string{"/__waf/healthz"}}}, "handle": []any{obj{"handler": "static_response", "status_code": 200}}},
		obj{"match": []any{obj{"path": []string{"/__waf/ip"}}}, "handle": []any{obj{"handler": "static_response", "status_code": 200, "body": "{http.vars.client_ip}"}}},
		// L'autotest de wafgen run arrive du loopback : il ne doit ni consommer ni
		// subir le rate limit de l'app. En service, le pair est toujours Traefik.
		obj{
			"match":  []any{obj{"not": []any{obj{"remote_ip": obj{"ranges": []string{"127.0.0.0/8", "::1/128"}}}}}},
			"handle": []any{rateLimit(in)},
		},
	}
	waf := obj{"handler": "waf", "load_owasp_crs": false, "directives": Directives(in)}
	encode := obj{"handler": "encode", "encodings": obj{"zstd": obj{}, "gzip": obj{}}, "prefer": []string{"zstd", "gzip"}}
	if others := otherHosts(in); len(others) > 0 {
		redirect := obj{"handler": "static_response", "status_code": 301, "headers": obj{
			"Location": []string{"https://" + in.Canonical + "{http.request.uri}"},
			// Les navigateurs gardent un 301 sans durée indéfiniment. Borné à un
			// jour, le canonique reste inversable.
			"Cache-Control": []string{"max-age=86400"},
		}}
		// Redirection après Coraza : une attaque sur un host non canonique prend
		// 403, comme l'autotest de wafgen run l'attend sur chaque host.
		inner = append(inner,
			obj{"handle": []any{waf}},
			obj{
				// Une cible opaque (GET a:@evil.com) n'a pas de / initial. Collée
				// derrière le canonique, elle changerait l'autorité de la Location.
				"match":  []any{obj{"host": others, "path": []string{"/*"}}},
				"handle": []any{redirect},
			},
			obj{"handle": []any{encode, rp}},
		)
	} else {
		inner = append(inner, obj{"handle": []any{waf, encode, rp}})
	}
	routes = append(routes, obj{"handle": []any{obj{"handler": "subroute", "routes": inner}}})
	return obj{
		"match":    []any{obj{"host": in.Hosts}},
		"handle":   []any{obj{"handler": "subroute", "routes": routes}},
		"terminal": true,
	}, nil
}

// Caddy ajoute la route de l'app en tête du serveur :8080 de la conf de base.
func Caddy(base []byte, in *Input) ([]byte, error) {
	var cfg obj
	if err := json.Unmarshal(base, &cfg); err != nil {
		return nil, fmt.Errorf("conf de base : %w", err)
	}
	apps, _ := cfg["apps"].(obj)
	httpApp, _ := apps["http"].(obj)
	servers, _ := httpApp["servers"].(obj)
	var srv obj
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s, _ := servers[n].(obj)
		if l, _ := s["listen"].([]any); len(l) == 1 && l[0] == ":8080" {
			srv = s
		}
	}
	if srv == nil {
		return nil, fmt.Errorf("conf de base : serveur :8080 introuvable")
	}
	route, err := SiteRoute(in)
	if err != nil {
		return nil, err
	}
	existing, _ := srv["routes"].([]any)
	srv["routes"] = append(append(accessLogRoutes(), route), existing...)
	if _, ok := srv["logs"]; ok {
		return nil, fmt.Errorf("conf de base : bloc logs inattendu sur le serveur :8080")
	}
	loggers := obj{}
	for _, h := range in.Hosts {
		loggers[h] = []string{""}
	}
	srv["logs"] = obj{"logger_names": loggers, "skip_unmapped_hosts": true}
	if _, ok := cfg["logging"]; ok {
		return nil, fmt.Errorf("conf de base : bloc logging inattendu, le filtre de X-Ademe-Edge le remplacerait")
	}
	cfg["logging"] = edgeLogging()
	return json.MarshalIndent(cfg, "", "  ")
}

// ---------- variables ops

var reHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$`)

func ParseHosts(s string) ([]string, error) {
	var out []string
	for _, h := range strings.Split(s, ",") {
		h = strings.TrimSpace(h)
		if !reHost.MatchString(h) || len(h) > 253 {
			return nil, fmt.Errorf("WAF_HOSTS : host %q invalide", h)
		}
		out = append(out, h)
	}
	if len(out) == 0 || len(out) > 20 {
		return nil, fmt.Errorf("WAF_HOSTS : 1 à 20 hosts")
	}
	return out, nil
}

type Ceilings struct {
	EventsPerSecond      int
	UploadMaxSize        int64
	DetectionOnlyMaxDays int
}

func DefaultCeilings() Ceilings {
	return Ceilings{EventsPerSecond: 100, UploadMaxSize: 100 << 20, DetectionOnlyMaxDays: 14}
}

func ParseSize(s string) (int64, error) {
	m := regexp.MustCompile(`^([0-9]{1,6})(MiB|KiB)$`).FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("taille %q : <n>MiB ou <n>KiB", s)
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	if m[2] == "MiB" {
		return n << 20, nil
	}
	return n << 10, nil
}

func ParseCeilings(s string) (Ceilings, error) {
	c := DefaultCeilings()
	if strings.TrimSpace(s) == "" {
		return c, nil
	}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			return c, fmt.Errorf("WAF_CEILINGS : %q", kv)
		}
		var err error
		switch k {
		case "events_per_second":
			c.EventsPerSecond, err = strconv.Atoi(v)
		case "upload_max_size":
			c.UploadMaxSize, err = ParseSize(v)
		case "detection_only_max_days":
			c.DetectionOnlyMaxDays, err = strconv.Atoi(v)
		default:
			err = fmt.Errorf("clé inconnue")
		}
		if err != nil {
			return c, fmt.Errorf("WAF_CEILINGS %s : %v", k, err)
		}
	}
	return c, nil
}

var reUninspectedPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{1,200}$`)

// ParseUninspected lit « POST /api/uploads 50MiB, PUT /fichiers/ 20MiB ».
// Un chemin terminé par / vaut pour tout ce qui commence par lui.
func ParseUninspected(s string, c Ceilings) ([]Uninspected, error) {
	var out []Uninspected
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	for _, e := range strings.Split(s, ",") {
		f := strings.Fields(e)
		if len(f) != 3 {
			return nil, fmt.Errorf("UNINSPECTED : « MÉTHODE /chemin TAILLE » attendu, pas %q", e)
		}
		if f[0] != "POST" && f[0] != "PUT" && f[0] != "PATCH" {
			return nil, fmt.Errorf("UNINSPECTED : méthode %q", f[0])
		}
		if !reUninspectedPath.MatchString(f[1]) || strings.Contains(f[1], "//") {
			return nil, fmt.Errorf("UNINSPECTED : chemin %q", f[1])
		}
		n, err := ParseSize(f[2])
		if err != nil || n > c.UploadMaxSize {
			return nil, fmt.Errorf("UNINSPECTED : taille %q (plafond %d octets)", f[2], c.UploadMaxSize)
		}
		out = append(out, Uninspected{Method: f[0], Path: f[1], Prefix: strings.HasSuffix(f[1], "/"), Max: n})
	}
	if len(out) > 5 {
		return nil, fmt.Errorf("UNINSPECTED : 5 chemins au plus")
	}
	return out, nil
}

// TenantFiles liste les fichiers Coraza présents dans le dossier du tenant.
func TenantFiles(etc string) map[string]bool {
	out := map[string]bool{}
	for _, n := range []string{"config.conf", "before.conf", "after.conf"} {
		if st, err := os.Stat(filepath.Join(etc, "tenant", "coraza", n)); err == nil && st.Mode().IsRegular() {
			out[n] = true
		}
	}
	return out
}
