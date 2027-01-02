package ops

import (
	"encoding/json"
	"github.com/incubateur-ademe/waf-base/internal/tenant"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChargerAPI(t *testing.T) {
	const alias = "incubateur-ademe/console-ops-config:alias.yaml"
	complet := envOptionnel(t)
	for nom, c := range map[string]struct {
		env     map[string]string
		sansApp bool
		erreur  string
		nil     bool
	}{
		"aucune variable":       {nil: true},
		"complète":              {env: map[string]string{EnvAPIAddr: ":3001", EnvAPIAlias: alias}},
		"sans alias":            {env: map[string]string{EnvAPIAddr: ":3001"}, erreur: "vont ensemble"},
		"sans adresse":          {env: map[string]string{EnvAPIAlias: alias}, erreur: "vont ensemble"},
		"cookie seul":           {env: map[string]string{EnvAPICookie: "c"}, erreur: "absents"},
		"port seul":             {env: map[string]string{EnvAPIAddr: "3001", EnvAPIAlias: alias}, erreur: "<hôte>:<port>"},
		"alias mal formé":       {env: map[string]string{EnvAPIAddr: ":3001", EnvAPIAlias: "alias.yaml"}, erreur: EnvAPIAlias},
		"vérification en clair": {env: map[string]string{EnvAPIAddr: ":3001", EnvAPIAlias: alias, EnvAPIOAuth2URL: "http://a.test/oauth2/auth"}, erreur: "URL https"},
		"sans App GitHub":       {env: map[string]string{EnvAPIAddr: ":3001", EnvAPIAlias: alias}, sansApp: true, erreur: "WAF_OPS_GITHUB_APP_ID"},
	} {
		t.Run(nom, func(t *testing.T) {
			o := chargerOptionnelles(func(k string) string {
				if v, ok := c.env[k]; ok {
					return v
				}
				if strings.HasPrefix(k, "WAF_OPS_GITHUB_") && !c.sansApp {
					return complet[k]
				}
				return ""
			}, FGP{}, t.TempDir())
			if e := o.Erreurs[optAPI]; (c.erreur == "") != (e == "") || !strings.Contains(e, c.erreur) {
				t.Fatalf("erreur %q, attendu %q", e, c.erreur)
			}
			if (o.API == nil) != (c.nil || c.erreur != "") {
				t.Fatalf("API %+v", o.API)
			}
			if o.API != nil && (o.API.OAuth2URL != oauth2URLParDefaut || o.API.Cookie != oauth2CookieParDefaut || o.API.Alias.Chemin != "alias.yaml") {
				t.Fatalf("API %+v", o.API)
			}
		})
	}
}

func TestReleve(t *testing.T) {
	a := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	p := Page{
		Controle: EtatControle{A: a}, Stages: []string{"prod"},
		Taches: []VueTache{{Nom: "audit", A: a, Ecarts: 1}},
		VMs:    []LigneVM{{Nom: "waf-1", Stage: "prod", IP: "192.0.2.7", Base: "v2", Repartiteur: "192.0.2.9", Ressources: 1}},
		Autres: []string{"écart de VM"},
		Apps: []VueApp{
			{Nom: "alpha", Stage: "prod", Plateforme: "scalingo", Repo: "org/alpha", Branche: "main", Dossier: "waf", Live: true, Mode: "enforce", Lock: "posée", Hosts: []string{"alpha.test"},
				VMs:    []VueVM{{Nom: "waf-1", IP: "192.0.2.7", Servi: "v2", Ressource: "waf-alpha", Trafic: &Chiffres{Requetes: 9, R403: 1}}},
				Ecarts: []string{"écart"}, Notes: []string{"note interne"},
				DNS:       []VueDNS{{Host: "alpha.test", Type: "A", Valeur: "192.0.2.1", Cloudflare: "non", Etat: "pointe ailleurs", KO: true}},
				Checklist: []Etape{{Nom: "DNS", Statut: etapeKO, Detail: "à changer"}},
				Depot: &VueDepot{Commit: "abc", BlockingPL: 1, DetectionPL: 2, Seuil: 5, Defaut: tenant.Default{Events: 300, Window: "1m"},
					Exclusions: []Exclusion{{Directive: "SecRuleRemoveById", Opts: "942100", Raison: "faux positif"}}}},
			{Nom: "beta", Stage: "preprod"},
		}}
	b, err := json.Marshal(releve(p))
	if err != nil {
		t.Fatal(err)
	}
	const attendu = `{"checked_at":"2026-12-30T10:00:00Z","items":[` +
		`{"app":"alpha","startup":null,"stage":"prod","hosts":["alpha.test"],"live":true,"mode":"enforce","paranoia_blocking":1,"paranoia_detection":2,"threshold":5,` +
		`"exclusions":[{"directive":"SecRuleRemoveById 942100","reason":"faux positif"}],"rate_limits":{"default":{"events":300,"window":"1m"}},` +
		`"dns":[{"host":"alpha.test","type":"A","value":"192.0.2.1","cloudflare":"non","state":"pointe ailleurs","valid":false}],` +
		`"instances":[{"vm":"waf-1","served":"v2"}],"gaps":["écart"],` +
		`"details":{"platform":"scalingo","lock":"set","checklist":[{"name":"DNS","status":"failed","detail":"à changer"}],` +
		`"instances":[{"vm":"waf-1","ip":"192.0.2.7","resource":"waf-alpha","traffic_24h":{"requests":9,"status_403":1,"status_429":0,"status_5xx":0}}],` +
		`"repo":{"name":"org/alpha","branch":"main","folder":"waf","commit":"abc"},"notes":["note interne"]}},` +
		`{"app":"beta","startup":null,"stage":"preprod","hosts":[],"live":false,"mode":"","instances":[],"gaps":[],"details":{"platform":"","lock":"unknown"}}],` +
		`"fleet":{"stages":["prod"],"tasks":[{"name":"audit","checked_at":"2026-12-30T10:00:00Z","gaps":1}],` +
		`"vms":[{"name":"waf-1","stage":"prod","ip":"192.0.2.7","base":"v2","load_balancer":"192.0.2.9","resources":1,"gaps":[]}],"other_gaps":["écart de VM"],"errors":[]}}`
	if string(b) != attendu {
		t.Fatalf("relevé\n%s\nattendu\n%s", b, attendu)
	}
}

func TestHandlerAPISansSession(t *testing.T) {
	e := envOptionnel(t)
	e[EnvAPIAddr], e[EnvAPIAlias] = ":3001", "incubateur-ademe/console-ops-config:alias.yaml"
	o := chargerOptionnelles(func(k string) string { return e[k] }, FGP{}, t.TempDir())
	if o.API == nil {
		t.Fatalf("API non configurée : %v", o.Erreurs)
	}
	h, _ := HandlerAPI(Config{Opt: o, State: t.TempDir()}, nil, io.Discard, io.Discard)
	for _, route := range []string{"GET /v1/me", "GET /v1/wafs", "POST /v1/checks/waf-app", "POST /v1/plans", "POST /v1/operations", "GET /v1/operations/x"} {
		w := httptest.NewRecorder()
		methode, chemin, _ := strings.Cut(route, " ")
		h.ServeHTTP(w, httptest.NewRequest(methode, chemin, nil))
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "not_connected") {
			t.Errorf("%s : %d %s", chemin, w.Code, w.Body)
		}
	}
}
