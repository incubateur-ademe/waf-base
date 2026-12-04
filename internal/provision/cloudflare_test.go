package provision

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/cloudflare"
	"github.com/incubateur-ademe/waf-base/internal/cloudflare/cftest"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

const cfToken = "jeton-cloudflare-de-test-qui-ne-doit-jamais-sortir"

const koyoExpr = `(http.host in {"koyo.example.org" "www.koyo.example.org"})`

// koyoZones : koyo en edge et en service, avec la zone koyo.example.org, et
// koyo-preprod dont le host est dans la même zone.
func koyoZones(t *testing.T, names ...string) []inventory.App {
	t.Helper()
	return koyoZonesLive(t, true, names...)
}

func koyoZonesLive(t *testing.T, live bool, names ...string) []inventory.App {
	t.Helper()
	y := strings.Replace(testInventory, "hosts: [koyo.example.org, www.koyo.example.org]\n",
		"hosts: [koyo.example.org, www.koyo.example.org]\n    edge: cloudflare\n    edge_zones: [koyo.example.org]\n", 1)
	if live {
		y = strings.Replace(y, "    host_header: upstream\n    live: false\n", "    host_header: upstream\n    live: true\n", 1)
	}
	y += `
  koyo-preprod:
    repo: incubateur-ademe/koyo
    platform: koyeb
    hosts: [preprod.koyo.example.org]
    host_header: upstream
    edge: cloudflare
    edge_zones: [koyo.example.org]
    live: true
`
	apps, err := inventory.Parse([]byte(y), map[string]bool{"scalingo": true, "koyeb": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		names = []string{"koyo"}
	}
	var out []inventory.App
	for _, n := range names {
		for _, a := range apps {
			if a.Name == n {
				out = append(out, a)
			}
		}
	}
	return out
}

func koyoTeam(f *fakeCoolify) {
	f.addShared("WAF_BASE", ptr(wafBaseLiteral))
	f.addShared("UPSTREAM_KOYO", ptr("https://koyo.koyeb.app"))
	f.addShared("ORIGIN_TOKEN_KOYO", ptr("jeton-origine-koyo"))
	f.addShared("UPSTREAM_KOYO_PREPROD", ptr("https://koyo-preprod.koyeb.app"))
	f.addShared("ORIGIN_TOKEN_KOYO_PREPROD", ptr("jeton-origine-koyo-preprod"))
}

func runCF(t *testing.T, url string, cf *cftest.Fake, apps []inventory.App, apply bool, secrets ...string) (string, error) {
	t.Helper()
	return runCFCfg(t, testConfig(url), cf, apps, apply, secrets...)
}

func runCFCfg(t *testing.T, cfg Config, cf *cftest.Fake, apps []inventory.App, apply bool, secrets ...string) (string, error) {
	t.Helper()
	c, err := coolify.New(cfg.URL, testToken)
	if err != nil {
		t.Fatal(err)
	}
	if cf != nil {
		if cfg.Cloudflare, err = cloudflare.NewAt(cf.URL, cfToken); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err = Run(context.Background(), c, cfg, apps, apply, &out)
	s := out.String()
	if err != nil {
		s += "\nerreur : " + err.Error()
	}
	for _, x := range append(secrets, testToken, cfToken) {
		if x != "" && strings.Contains(s, x) {
			t.Fatalf("secret ou jeton dans la sortie :\n%s", s)
		}
	}
	return s, err
}

func edgeValue(t *testing.T, r map[string]any) string {
	t.Helper()
	ap, _ := r["action_parameters"].(map[string]any)
	hs, _ := ap["headers"].(map[string]any)
	h, _ := hs["X-Ademe-Edge"].(map[string]any)
	v, _ := h["value"].(string)
	return v
}

func ruleByRef(rules []map[string]any, ref string) map[string]any {
	for _, r := range rules {
		if r["ref"] == ref {
			return r
		}
	}
	return nil
}

func TestEdgeCloudflareCreation(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")

	out, err := runCF(t, srv.URL, cf, koyoZones(t), false)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out,
		"+ variable d'équipe EDGE_SECRET_KOYO = (générée, valeur masquée)",
		"+ règle Cloudflare waf-edge-koyo, zone koyo.example.org, dans un ruleset http_request_late_transform à créer : "+koyoExpr+", X-Ademe-Edge = EDGE_SECRET_KOYO",
		"plan seul",
	)
	if len(cf.Writes()) != 0 || f.shared("EDGE_SECRET_KOYO") != nil {
		t.Fatalf("écritures sans --apply : %v", cf.Writes())
	}

	out, err = runCF(t, srv.URL, cf, koyoZones(t), true)
	secret := ""
	if sh := f.shared("EDGE_SECRET_KOYO"); sh != nil && sh.Value != nil {
		secret = *sh.Value
	}
	if err != nil || !reGenere.MatchString(secret) {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("secret généré dans la sortie :\n%s", out)
	}
	mustContain(t, out, "idempotence vérifiée")
	rules := cf.Rules("koyo.example.org")
	if len(rules) != 1 || rules[0]["ref"] != "waf-edge-koyo" || rules[0]["expression"] != koyoExpr || edgeValue(t, rules[0]) != secret {
		t.Fatalf("règles : %d, ref %v, expression %v", len(rules), rules[0]["ref"], rules[0]["expression"])
	}
	if w := cf.Writes(); len(w) != 1 || !strings.HasSuffix(w[0], "/rulesets") || !strings.HasPrefix(w[0], "POST ") {
		t.Fatalf("écritures Cloudflare : %v", w)
	}
}

func TestEdgeCloudflareAjoutSansToucherAuxAutres(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	cf.AddRule("koyo.example.org", map[string]any{"ref": "cache", "action": "rewrite", "expression": "true",
		"action_parameters": map[string]any{"headers": map[string]any{"X-Autre": map[string]any{"operation": "set", "value": "1"}}}})
	cf.AddRule("koyo.example.org", map[string]any{"action": "rewrite", "expression": `(http.host eq "api.koyo.example.org")`, "enabled": false,
		"action_parameters": map[string]any{"headers": map[string]any{"X-Api": map[string]any{"operation": "remove"}}}})
	before := cf.Rules("koyo.example.org")

	out, err := runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "+ règle Cloudflare waf-edge-koyo, zone koyo.example.org : "+koyoExpr+", X-Ademe-Edge = EDGE_SECRET_KOYO", "idempotence vérifiée")
	if strings.Contains(out, "variable d'équipe EDGE_SECRET_KOYO") || strings.Contains(out, "action ops : retirer") {
		t.Fatalf("secret recréé ou règle étrangère signalée :\n%s", out)
	}
	after := cf.Rules("koyo.example.org")
	if len(after) != 3 || !reflect.DeepEqual(after[:2], before) {
		t.Fatalf("règles en place modifiées ou déplacées :\navant %v\naprès %v", before, after[:2])
	}
	if after[2]["ref"] != "waf-edge-koyo" || edgeValue(t, after[2]) != edgeSecretFactice {
		t.Fatalf("règle ajoutée : ref %v", after[2]["ref"])
	}
}

func TestEdgeCloudflareMiseAJourDeLaSeuleRegle(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	cf.AddRule("koyo.example.org", map[string]any{"ref": "cache", "action": "rewrite", "expression": "true",
		"action_parameters": map[string]any{"headers": map[string]any{"X-Autre": map[string]any{"operation": "set", "value": "1"}}}})
	id := cf.AddRule("koyo.example.org", map[string]any{"ref": "waf-edge-koyo", "action": "rewrite", "enabled": false,
		"expression":        `(http.host in {"koyo.example.org"})`,
		"action_parameters": map[string]any{"headers": map[string]any{"X-Ademe-Edge": map[string]any{"operation": "set", "value": "ancien-secret-de-plus-de-32-caracteres-0123"}}}})
	before := cf.Rules("koyo.example.org")[0]

	out, err := runCF(t, srv.URL, cf, koyoZones(t), false, edgeSecretFactice, "ancien-secret")
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out,
		"~ règle Cloudflare waf-edge-koyo, zone koyo.example.org : expression différente de "+koyoExpr+" ; règle désactivée ; valeur de X-Ademe-Edge différente du secret de l'app",
		"13 changement(s) prévu(s)",
	)
	if len(cf.Writes()) != 0 {
		t.Fatalf("écritures Cloudflare sans --apply : %v", cf.Writes())
	}
	out, err = runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice, "ancien-secret")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "idempotence vérifiée")
	rules := cf.Rules("koyo.example.org")
	if len(rules) != 2 || !reflect.DeepEqual(rules[0], before) || rules[1]["id"] != id || rules[1]["enabled"] != true || edgeValue(t, rules[1]) != edgeSecretFactice {
		t.Fatalf("règles : %d, autre intacte %t, id %v", len(rules), reflect.DeepEqual(rules[0], before), rules[1]["id"])
	}
	w := cf.Writes()
	if len(w) != 1 || !strings.HasPrefix(w[0], "PATCH ") || !strings.HasSuffix(w[0], "/rules/"+id) {
		t.Fatalf("écritures Cloudflare : %v", w)
	}
}

func TestEdgeCloudflareSecretGenereRemplaceLaValeur(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	cf.AddRule("koyo.example.org", map[string]any{"ref": "waf-edge-koyo", "action": "rewrite", "expression": koyoExpr,
		"action_parameters": map[string]any{"headers": map[string]any{"X-Ademe-Edge": map[string]any{"operation": "set", "value": edgeSecretFactice}}}})
	out, err := runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "~ règle Cloudflare waf-edge-koyo, zone koyo.example.org : valeur de X-Ademe-Edge remplacée par le secret généré", "idempotence vérifiée")
	if v := edgeValue(t, cf.Rules("koyo.example.org")[0]); v != *f.shared("EDGE_SECRET_KOYO").Value || v == edgeSecretFactice {
		t.Fatal("règle non alignée sur le secret généré")
	}
}

func TestEdgeCloudflareDeuxAppsDansUneZoneSansRuleset(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	out, err := runCF(t, srv.URL, cf, koyoZones(t, "koyo", "koyo-preprod"), true)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "idempotence vérifiée")
	rules := cf.Rules("koyo.example.org")
	p := ruleByRef(rules, "waf-edge-koyo-preprod")
	if len(rules) != 2 || ruleByRef(rules, "waf-edge-koyo") == nil || p == nil || p["expression"] != `(http.host in {"preprod.koyo.example.org"})` {
		t.Fatalf("règles : %v", rules)
	}
	if edgeValue(t, p) != *f.shared("EDGE_SECRET_KOYO_PREPROD").Value || edgeValue(t, p) == edgeValue(t, ruleByRef(rules, "waf-edge-koyo")) {
		t.Fatal("secrets des deux apps confondus")
	}
}

func TestEdgeCloudflareRegleEtrangereSignalee(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	manuelle := cf.AddRule("koyo.example.org", map[string]any{"action": "rewrite", "expression": `(http.host eq "koyo.example.org")`,
		"action_parameters": map[string]any{"headers": map[string]any{"x-ademe-edge": map[string]any{"operation": "set", "value": edgeSecretFactice}}}})
	before := cf.Rules("koyo.example.org")
	out, err := runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "! action ops : retirer de la zone koyo.example.org la règle "+manuelle+", qui touche X-Ademe-Edge hors des règles attendues", "idempotence vérifiée")
	if after := cf.Rules("koyo.example.org"); !reflect.DeepEqual(after[0], before[0]) {
		t.Fatal("règle manuelle modifiée")
	}
}

func TestEdgeCloudflareSecretInutilisable(t *testing.T) {
	for _, tc := range []struct {
		name, note string
		set        func(*fakeShared)
		value      string
	}{
		{"verrouillée", "EDGE_SECRET_KOYO illisible (variable verrouillée) : règles Cloudflare non posées", func(s *fakeShared) { s.Locked = true }, edgeSecretFactice},
		{"sans read:sensitive", "EDGE_SECRET_KOYO illisible (jeton sans read:sensitive) : règles Cloudflare non posées", func(s *fakeShared) { s.Hidden = true }, edgeSecretFactice},
		{"vide", "EDGE_SECRET_KOYO vide : règles Cloudflare non posées", func(*fakeShared) {}, ""},
		{"hors format", "action ops : remplacer EDGE_SECRET_KOYO, wafgen run refuse de démarrer avec WAF_EDGE=cloudflare et ce secret", func(*fakeShared) {}, "openssl rand -hex 16"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := newFake(t, testToken)
			koyoTeam(f)
			tc.set(f.addShared("EDGE_SECRET_KOYO", ptr(tc.value)))
			cf := cftest.New(t, cfToken)
			cf.AddZone("koyo.example.org")
			out, err := runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			mustContain(t, out, tc.note)
			if len(cf.Requests) != 0 || strings.Contains(out, "règle Cloudflare waf-edge") {
				t.Fatalf("Cloudflare appelé sans secret utilisable : %v\n%s", cf.Requests, out)
			}
		})
	}
}

func TestPasDeRegleSansEdge(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	apps := koyoZones(t)
	apps[0].Edge = ""
	out, err := runCF(t, srv.URL, cf, apps, true)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(cf.Requests) != 0 || f.shared("EDGE_SECRET_KOYO") != nil || strings.Contains(out, "EDGE") {
		t.Fatalf("règle ou secret pour une app hors edge : %v\n%s", cf.Requests, out)
	}
}

func TestEdgeCloudflareErreurs(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	out, err := runCF(t, srv.URL, cf, koyoZones(t), false, edgeSecretFactice)
	if err == nil || !strings.Contains(err.Error(), "zone Cloudflare koyo.example.org : koyo.example.org : zone absente ou hors du jeton Cloudflare") {
		t.Fatalf("zone absente : %v\n%s", err, out)
	}
	z := cf.AddZone("koyo.example.org")
	cf.Fail["POST /client/v4/zones/"+z+"/rulesets"] = 400
	out, err = runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice)
	if err == nil || !strings.Contains(err.Error(), "règle Cloudflare waf-edge-koyo, zone koyo.example.org : Cloudflare POST") || !strings.Contains(err.Error(), "HTTP 400, codes 20021") {
		t.Fatalf("erreur Cloudflare : %v\n%s", err, out)
	}

	out, err = runCF(t, srv.URL, nil, koyoZones(t), false, edgeSecretFactice)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out, "! règles Cloudflare non vérifiées : CLOUDFLARE_API_TOKEN absent")
}

func TestMainJetonCloudflare(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	y := strings.Replace(testInventory, "hosts: [koyo.example.org, www.koyo.example.org]\n",
		"hosts: [koyo.example.org, www.koyo.example.org]\n    edge: cloudflare\n    edge_zones: [koyo.example.org]\n", 1)
	inv := t.TempDir() + "/inventaire.yaml"
	if err := os.WriteFile(inv, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"COOLIFY_URL": srv.URL, "COOLIFY_TOKEN": testToken, "WAF_OPS_PROJECT_UUID": "proj-waf",
		"WAF_OPS_SERVER_UUID": "srv-waf-1", "WAF_OPS_DESTINATION_UUID": "dest-waf", "WAF_OPS_GITHUB_APP_UUID": ghAppUUID,
	}
	main := func(app string) error {
		var out, errw bytes.Buffer
		return Main(context.Background(), []string{"--etc", "../..", "--inventaire", inv, "--app", app}, func(k string) string { return env[k] }, &out, &errw)
	}
	if err := main("koyo"); err == nil || !strings.Contains(err.Error(), "CLOUDFLARE_API_TOKEN manquant, requis pour les edge_zones de koyo") {
		t.Fatalf("sans jeton : %v", err)
	}
	if err := main("waf-pilote"); err != nil {
		t.Fatalf("app hors edge sans jeton Cloudflare : %v", err)
	}
	env["CLOUDFLARE_API_TOKEN"] = "a b"
	if err := main("koyo"); err == nil || strings.Contains(err.Error(), "a b") {
		t.Fatalf("jeton invalide : %v", err)
	}
}

func TestEdgeCloudflareEnabledAbsentEtZoneInactive(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	cf.OmitEnabled = true
	out, err := runCF(t, srv.URL, cf, koyoZones(t), true, edgeSecretFactice)
	if err != nil {
		t.Fatalf("enabled absent : %v\n%s", err, out)
	}
	mustContain(t, out, "idempotence vérifiée")

	cf.Status["koyo.example.org"] = "pending"
	out, err = runCF(t, srv.URL, cf, koyoZones(t), false, edgeSecretFactice)
	if err == nil || !strings.Contains(err.Error(), "koyo.example.org : zone non active chez Cloudflare") {
		t.Fatalf("zone pending : %v\n%s", err, out)
	}
}

func TestCreationDuSecretRefuseeHorsAdmin(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.notAdmin = true
	out, err := run(t, srv.URL, koyoEdge(t), true)
	if err == nil || !strings.Contains(err.Error(), "création de EDGE_SECRET_KOYO : Coolify POST /api/v1/team/envs : HTTP 403") ||
		!strings.Contains(err.Error(), "admin de l'équipe") {
		t.Fatalf("erreur : %v\n%s", err, out)
	}
	if f.appByName("waf-koyo-1") != nil {
		t.Fatal("app créée malgré l'échec de la variable d'équipe")
	}
}

func TestEdgeCloudflareHorsLive(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	apps := koyoZonesLive(t, false)
	out, err := runCF(t, srv.URL, cf, apps, true)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "+ variable d'équipe EDGE_SECRET_KOYO = (générée, valeur masquée)", "! "+cloudflare.NotLive, "idempotence vérifiée")
	if len(cf.Writes()) != 0 || strings.Contains(out, "règle Cloudflare waf-edge") {
		t.Fatalf("règle posée pour une app hors live : %v\n%s", cf.Writes(), out)
	}

	id := cf.AddRule("koyo.example.org", map[string]any{"ref": "waf-edge-koyo", "action": "rewrite", "expression": koyoExpr,
		"action_parameters": map[string]any{"headers": map[string]any{"X-Ademe-Edge": map[string]any{"operation": "set", "value": edgeSecretFactice}}}})
	out, err = runCF(t, srv.URL, cf, apps, false, edgeSecretFactice)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out, "! action ops : retirer de la zone koyo.example.org la règle "+id+", qui touche X-Ademe-Edge hors des règles attendues")
	if len(cf.Writes()) != 0 {
		t.Fatalf("écritures Cloudflare : %v", cf.Writes())
	}
}

func TestEdgeCloudflareRegleDUneAppSortieDEdge(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	orpheline := cf.AddRule("koyo.example.org", map[string]any{"ref": "waf-edge-koyo-preprod", "action": "rewrite", "expression": "true",
		"action_parameters": map[string]any{"headers": map[string]any{"X-Ademe-Edge": map[string]any{"operation": "set", "value": "ancien-" + edgeSecretFactice}}}})
	cfg := testConfig(srv.URL)
	all := koyoZones(t, "koyo", "koyo-preprod")
	all[1].Edge, all[1].EdgeZones = "", nil
	cfg.Inventory = all
	out, err := runCFCfg(t, cfg, cf, all[:1], true, edgeSecretFactice)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "! action ops : retirer de la zone koyo.example.org la règle "+orpheline+", qui touche X-Ademe-Edge hors des règles attendues", "idempotence vérifiée")

	cfg.Inventory = koyoZones(t, "koyo", "koyo-preprod")
	out, err = runCFCfg(t, cfg, cf, all[:1], false, edgeSecretFactice)
	if err != nil || strings.Contains(out, "action ops : retirer") {
		t.Fatalf("règle d'une app en edge d'un autre stage signalée : %v\n%s", err, out)
	}
}

func TestEdgeLitteralDuJumeau(t *testing.T) {
	for _, tc := range []struct {
		name, self, err string
		hidden          bool
	}{
		{name: "repris"},
		{name: "même valeur des deux côtés", self: edgeSecretFactice},
		{name: "valeurs différentes", self: "autre-" + edgeSecretFactice, err: "WAF_EDGE_SECRET littéraux différents entre l'app et ses jumeaux : créer EDGE_SECRET_KOYO à la main"},
		{name: "jumeau illisible", hidden: true, err: "WAF_EDGE_SECRET de waf-koyo-1 illisible"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := newFake(t, testToken)
			koyoTeam(f)
			twin := f.addApp("waf-koyo-1", "dest-waf", nil)
			twin.setEnv(f, "WAF_EDGE_SECRET", ptr(edgeSecretFactice), false, true)
			twin.hidden = tc.hidden
			if tc.self != "" {
				self := f.addApp("waf-koyo-preprod", "dest-waf-preprod", nil)
				self.setEnv(f, "WAF_EDGE_SECRET", ptr(tc.self), false, true)
			}
			cf := cftest.New(t, cfToken)
			cf.AddZone("koyo.example.org")
			out, err := runCFCfg(t, preprodConfig(srv.URL), cf, koyoZones(t), true, edgeSecretFactice, tc.self)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) || f.shared("EDGE_SECRET_KOYO") != nil || len(cf.Writes()) != 0 {
					t.Fatalf("erreur : %v\n%s", err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			mustContain(t, out, "(valeur littérale de WAF_EDGE_SECRET reprise, masquée)", "idempotence vérifiée")
			if sh := f.shared("EDGE_SECRET_KOYO"); sh == nil || *sh.Value != edgeSecretFactice || edgeValue(t, cf.Rules("koyo.example.org")[0]) != edgeSecretFactice {
				t.Fatal("littéral du jumeau non repris")
			}
		})
	}
}

func TestMainInventaireComplet(t *testing.T) {
	f, srv := newFake(t, testToken)
	koyoTeam(f)
	f.addShared("EDGE_SECRET_KOYO", ptr(edgeSecretFactice))
	cf := cftest.New(t, cfToken)
	cf.AddZone("koyo.example.org")
	cf.AddRule("koyo.example.org", map[string]any{"ref": "waf-edge-koyo-preprod", "action": "rewrite", "expression": `(http.host in {"preprod.koyo.example.org"})`,
		"action_parameters": map[string]any{"headers": map[string]any{"X-Ademe-Edge": map[string]any{"operation": "set", "value": "autre-" + edgeSecretFactice}}}})
	y := strings.Replace(testInventory, "hosts: [koyo.example.org, www.koyo.example.org]\n",
		"hosts: [koyo.example.org, www.koyo.example.org]\n    edge: cloudflare\n    edge_zones: [koyo.example.org]\n", 1)
	y = strings.Replace(y, "    host_header: upstream\n    live: false\n", "    host_header: upstream\n    live: true\n", 1) + `
  koyo-preprod:
    repo: incubateur-ademe/koyo
    platform: koyeb
    hosts: [preprod.koyo.example.org]
    host_header: upstream
    edge: cloudflare
    edge_zones: [koyo.example.org]
    live: true
`
	inv := t.TempDir() + "/inventaire.yaml"
	if err := os.WriteFile(inv, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := newCloudflare
	newCloudflare = func(token string) (cloudflare.API, error) { return cloudflare.NewAt(cf.URL, token) }
	t.Cleanup(func() { newCloudflare = prev })
	env := map[string]string{
		"COOLIFY_URL": srv.URL, "COOLIFY_TOKEN": testToken, "WAF_OPS_PROJECT_UUID": "proj-waf", "CLOUDFLARE_API_TOKEN": cfToken,
		"WAF_OPS_SERVER_UUID": "srv-waf-1", "WAF_OPS_DESTINATION_UUID": "dest-waf", "WAF_OPS_GITHUB_APP_UUID": ghAppUUID,
	}
	var out, errw bytes.Buffer
	err := Main(context.Background(), []string{"--etc", "../..", "--inventaire", inv, "--app", "koyo"}, func(k string) string { return env[k] }, &out, &errw)
	if err != nil {
		t.Fatalf("%v\n%s", err, errw.String())
	}
	mustContain(t, out.String(), "+ règle Cloudflare waf-edge-koyo, zone koyo.example.org")
	if strings.Contains(out.String(), "action ops : retirer") || strings.Contains(out.String(), edgeSecretFactice) {
		t.Fatalf("règle de koyo-preprod signalée hors de l'inventaire complet :\n%s", out.String())
	}
}

// ngcProxy : app en edge proxy, derrière le reverse proxy de la startup. Son
// host est interne et résout vers les VM WAF.
func ngcProxy(t *testing.T) []inventory.App {
	t.Helper()
	y := testInventory + `
  ngc:
    repo: incubateur-ademe/ngc
    platform: scalingo
    hosts: [ngc.waf.example.org]
    host_header: visitor
    edge: proxy
    live: true
`
	apps, err := inventory.Parse([]byte(y), map[string]bool{"scalingo": true, "koyeb": true})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == "ngc" {
			return []inventory.App{a}
		}
	}
	t.Fatal("app ngc absente")
	return nil
}

func ngcTeam(f *fakeCoolify) {
	f.addShared("WAF_BASE", ptr(wafBaseLiteral))
	f.addShared("UPSTREAM_NGC", ptr("https://ngc.osc-fr1.scalingo.io"))
}

var noteNGC = fmt.Sprintf(noteProxy, "EDGE_SECRET_NGC")

func TestEdgeProxySecretGenereSansCloudflare(t *testing.T) {
	f, srv := newFake(t, testToken)
	ngcTeam(f)
	cf := cftest.New(t, cfToken)
	cf.AddZone("waf.example.org")
	if Bloquante(noteNGC) {
		t.Fatalf("note de transmission bloquante : %s", noteNGC)
	}

	out, err := runCF(t, srv.URL, cf, ngcProxy(t), false)
	if err != nil || f.shared("EDGE_SECRET_NGC") != nil || len(f.writes) != 0 {
		t.Fatalf("plan seul : %v, %v\n%s", err, f.writes, out)
	}
	mustContain(t, out,
		"+ variable d'équipe EDGE_SECRET_NGC = (générée, valeur masquée)",
		`+ env WAF_EDGE_SECRET = "{{team.EDGE_SECRET_NGC}}"`,
		`+ env WAF_EDGE = "proxy"`,
		noteNGC,
	)

	out, err = runCF(t, srv.URL, cf, ngcProxy(t), true)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustContain(t, out, "+ variable d'équipe EDGE_SECRET_NGC = (générée, valeur masquée)", noteNGC, "idempotence vérifiée")
	for _, k := range []string{"Cloudflare", "edge_zones", "retenue", "refuse de démarrer", "action ops"} {
		if strings.Contains(out, k) {
			t.Fatalf("sortie avec %q pour une app en edge proxy :\n%s", k, out)
		}
	}
	if len(cf.Requests) != 0 {
		t.Fatalf("Cloudflare appelé pour une app en edge proxy : %v", cf.Requests)
	}
	sh := f.shared("EDGE_SECRET_NGC")
	if sh == nil || sh.Value == nil || !reGenere.MatchString(*sh.Value) || !cloudflare.ValidSecret(*sh.Value) {
		t.Fatalf("EDGE_SECRET_NGC : %+v", sh)
	}
	generated := *sh.Value
	a := f.appByName("waf-ngc-1")
	if e := a.env("WAF_EDGE_SECRET"); e == nil || e.Value == nil || *e.Value != "{{team.EDGE_SECRET_NGC}}" || e.Buildtime || !e.Runtime {
		t.Fatalf("WAF_EDGE_SECRET : %+v", e)
	}
	if e := a.env("WAF_EDGE"); e == nil || e.Value == nil || *e.Value != "proxy" || e.Buildtime || !e.Runtime {
		t.Fatalf("WAF_EDGE : %+v", e)
	}

	n := len(f.writes)
	out, err = runCF(t, srv.URL, cf, ngcProxy(t), true, generated)
	if err != nil || len(f.writes) != n || *f.shared("EDGE_SECRET_NGC").Value != generated {
		t.Fatalf("second passage : %v, %d écritures\n%s", err, len(f.writes)-n, out)
	}
	mustContain(t, out, noteNGC)
	if strings.Contains(out, "variable d'équipe EDGE_SECRET_NGC") || len(cf.Requests) != 0 {
		t.Fatalf("secret régénéré ou Cloudflare appelé :\n%s", out)
	}
}

func TestEdgeProxySecretEnPlace(t *testing.T) {
	for _, tc := range []struct {
		nom, valeur, note string
	}{
		{"valide", edgeSecretFactice, ""},
		{"hors format", "openssl rand -hex 16", "action ops : remplacer EDGE_SECRET_NGC, wafgen run refuse de démarrer avec WAF_EDGE=proxy et ce secret"},
	} {
		t.Run(tc.nom, func(t *testing.T) {
			f, srv := newFake(t, testToken)
			ngcTeam(f)
			f.addShared("EDGE_SECRET_NGC", ptr(tc.valeur))
			out, err := runCF(t, srv.URL, nil, ngcProxy(t), true, edgeSecretFactice)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			mustContain(t, out, noteNGC, `+ env WAF_EDGE = "proxy"`)
			if tc.note != "" {
				mustContain(t, out, tc.note)
			} else if strings.Contains(out, "action ops") {
				t.Fatalf("action ops avec un secret valide :\n%s", out)
			}
			if strings.Contains(out, "variable d'équipe EDGE_SECRET_NGC") || strings.Contains(out, "Cloudflare") {
				t.Fatalf("secret régénéré ou note Cloudflare :\n%s", out)
			}
			if *f.shared("EDGE_SECRET_NGC").Value != tc.valeur {
				t.Fatal("secret en place modifié")
			}
		})
	}
}

// planEdge reste réservée à edge cloudflare : pour une app en edge proxy, ni
// règle, ni note, ni appel à Cloudflare, avec ou sans jeton.
func TestPlanEdgeIgnoreProxy(t *testing.T) {
	cf := cftest.New(t, cfToken)
	cf.AddZone("waf.example.org")
	api, err := cloudflare.NewAt(cf.URL, cfToken)
	if err != nil {
		t.Fatal(err)
	}
	app := ngcProxy(t)[0]
	app.EdgeZones = []string{"waf.example.org"}
	for _, c := range []struct {
		nom string
		cf  cloudflare.API
		s   cloudflare.Secret
		gen bool
	}{
		{"jeton, secret valide", api, cloudflare.Secret{Value: edgeSecretFactice}, false},
		{"jeton, secret à générer", api, cloudflare.Secret{Defaut: cloudflare.SecretAbsente}, true},
		{"sans jeton", nil, cloudflare.Secret{Value: edgeSecretFactice}, false},
	} {
		ap := AppPlan{App: app, Name: "waf-ngc-1"}
		p := &Plan{}
		err := planEdge(context.Background(), c.cf, p, &ap, c.s, c.gen, map[string]cloudflare.ZoneState{}, map[string]map[string]bool{})
		if err != nil || len(ap.Rules) != 0 || len(ap.Notes) != 0 || len(p.Notes) != 0 || ap.GenSecret || ap.Adopt {
			t.Fatalf("%s : %v, %+v, %v", c.nom, err, ap, p.Notes)
		}
	}
	if len(cf.Requests) != 0 {
		t.Fatalf("Cloudflare appelé : %v", cf.Requests)
	}
}

func TestEdgeProxyLitteralDuJumeau(t *testing.T) {
	for _, tc := range []struct {
		name, self, err string
	}{
		{name: "repris"},
		{name: "valeurs différentes", self: "autre-" + edgeSecretFactice, err: "WAF_EDGE_SECRET littéraux différents entre l'app et ses jumeaux : créer EDGE_SECRET_NGC à la main avec la valeur du proxy de la startup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := newFake(t, testToken)
			ngcTeam(f)
			twin := f.addApp("waf-ngc-1", "dest-waf", nil)
			twin.setEnv(f, "WAF_EDGE_SECRET", ptr(edgeSecretFactice), false, true)
			if tc.self != "" {
				self := f.addApp("waf-ngc-preprod", "dest-waf-preprod", nil)
				self.setEnv(f, "WAF_EDGE_SECRET", ptr(tc.self), false, true)
			}
			out, err := runCFCfg(t, preprodConfig(srv.URL), nil, ngcProxy(t), true, edgeSecretFactice, tc.self)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) || f.shared("EDGE_SECRET_NGC") != nil {
					t.Fatalf("erreur : %v\n%s", err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			mustContain(t, out, "(valeur littérale de WAF_EDGE_SECRET reprise, masquée)", noteNGC, "idempotence vérifiée")
			if sh := f.shared("EDGE_SECRET_NGC"); sh == nil || *sh.Value != edgeSecretFactice {
				t.Fatal("littéral du jumeau non repris")
			}
		})
	}
}

// Une app en edge proxy n'a pas d'edge_zones : provision ne demande pas de
// jeton Cloudflare pour elle.
func TestMainEdgeProxySansJetonCloudflare(t *testing.T) {
	f, srv := newFake(t, testToken)
	ngcTeam(f)
	y := testInventory + `
  ngc:
    repo: incubateur-ademe/ngc
    platform: scalingo
    hosts: [ngc.waf.example.org]
    host_header: visitor
    edge: proxy
    live: true
`
	inv := t.TempDir() + "/inventaire.yaml"
	if err := os.WriteFile(inv, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"COOLIFY_URL": srv.URL, "COOLIFY_TOKEN": testToken, "WAF_OPS_PROJECT_UUID": "proj-waf",
		"WAF_OPS_SERVER_UUID": "srv-waf-1", "WAF_OPS_DESTINATION_UUID": "dest-waf", "WAF_OPS_GITHUB_APP_UUID": ghAppUUID,
	}
	var out, errw bytes.Buffer
	if err := Main(context.Background(), []string{"--etc", "../..", "--inventaire", inv, "--app", "ngc"}, func(k string) string { return env[k] }, &out, &errw); err != nil {
		t.Fatalf("app en edge proxy sans jeton Cloudflare : %v\n%s", err, errw.String())
	}
	mustContain(t, out.String(), `+ env WAF_EDGE = "proxy"`, noteNGC)
}
