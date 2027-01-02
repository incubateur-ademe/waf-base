package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/identite"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
)

type fauxOperateur struct {
	user string
	err  error
}

func (f fauxOperateur) Operateur(context.Context, *http.Request) (string, error) {
	return f.user, f.err
}

type fauxCoolify struct {
	provision.API
	apps    []coolify.AppSummary
	deploys []string
	team    []coolify.SharedEnv
	status  string
	err     error
}

func (f *fauxCoolify) GetApplication(context.Context, string) (coolify.Application, error) {
	return coolify.Application{"status": f.status}, nil
}

func (f *fauxCoolify) ListTeamEnvs(context.Context) ([]coolify.SharedEnv, error) {
	return f.team, nil
}

func (f *fauxCoolify) CreateTeamEnv(_ context.Context, w coolify.SharedEnvWrite) error {
	f.team = append(f.team, coolify.SharedEnv{Key: w.Key, Value: coolify.Str{Set: true, Value: w.Value}})
	return f.err
}

func (f *fauxCoolify) ListApplications(context.Context) ([]coolify.AppSummary, error) {
	return f.apps, nil
}

func (f *fauxCoolify) Deploy(_ context.Context, uuid string, force bool) (string, error) {
	f.deploys = append(f.deploys, fmt.Sprintf("%s force=%v", uuid, force))
	return "dep-1", f.err
}

func ecrituresTest(t *testing.T) (*Ecritures, *fauxCoolify, *fauxCoolify, *bytes.Buffer) {
	t.Helper()
	lec := &fauxCoolify{apps: []coolify.AppSummary{{UUID: "uuid-tacct", Name: "waf-tacct-1"}}}
	ecr := &fauxCoolify{}
	var audit bytes.Buffer
	e := &Ecritures{
		Cfg: Config{
			CoolifyURL: "https://coolify.example.org",
			Stages:     map[string]bool{"prod": true, "preprod": true},
			Provision:  &Provision{Project: "proj", GithubApp: "gh", VMs: map[string]ProvisionVM{"1": {Server: "srv1", Destination: "dst1"}, "preprod": {Server: "srvp", Destination: "dstp"}}},
		},
		Source: func(context.Context) ([]byte, map[string]bool, error) {
			return []byte(testInventory), map[string]bool{"scalingo": true, "koyeb": true}, nil
		},
		Lecture: lec, Ecriture: ecr,
		Identite:   fauxOperateur{user: "alice"},
		Audit:      &audit,
		Maintenant: func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) },
	}
	return e, lec, ecr, &audit
}

func servir(e *Ecritures) http.Handler {
	return HandlerConsole("", func(context.Context) ([]byte, map[string]bool, error) { return nil, nil, errors.New("inutile") }, e)
}

func poster(h http.Handler, chemin string, form url.Values, memeSite bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, chemin, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if memeSite {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func lire(h http.Handler, chemin string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, chemin, nil))
	return w
}

func remplacerPlan(t *testing.T, compute func(context.Context, provision.API, provision.Config, []inventory.App) (*provision.Plan, error), run func(context.Context, provision.API, provision.Config, []inventory.App, bool, io.Writer) error) {
	t.Helper()
	c, r := computePlan, runProvision
	t.Cleanup(func() { computePlan, runProvision = c, r })
	if compute != nil {
		computePlan = compute
	}
	if run != nil {
		runProvision = run
	}
}

func planCreation(context.Context, provision.API, provision.Config, []inventory.App) (*provision.Plan, error) {
	return &provision.Plan{Apps: []provision.AppPlan{{Name: "waf-tacct-1", Create: true, Fields: []provision.Change{{Key: "name", New: "waf-tacct-1"}}}}}, nil
}

func TestEcrituresAbsentes(t *testing.T) {
	h := servir(nil)
	for _, c := range []string{"/provision?app=tacct&vm=1", "/deployer?app=tacct&vm=1"} {
		if w := lire(h, c); w.Code == http.StatusOK && strings.Contains(w.Body.String(), "<form") {
			t.Fatalf("%s servi sans jeton d'écriture", c)
		}
	}
}

func TestEcrituresIdentite(t *testing.T) {
	e, _, _, _ := ecrituresTest(t)
	e.Identite = fauxOperateur{err: identite.ErrNonConnecte}
	if w := lire(servir(e), "/provision?app=tacct&vm=1"); w.Code != http.StatusUnauthorized {
		t.Fatalf("sans session : %d", w.Code)
	}
	e.Identite = fauxOperateur{err: errors.New("oauth2-proxy injoignable")}
	if w := lire(servir(e), "/provision?app=tacct&vm=1"); w.Code != http.StatusBadGateway {
		t.Fatalf("oauth2-proxy en panne : %d", w.Code)
	}
}

func TestEcrituresAutreOrigine(t *testing.T) {
	e, _, ecr, audit := ecrituresTest(t)
	appele := false
	remplacerPlan(t, nil, func(context.Context, provision.API, provision.Config, []inventory.App, bool, io.Writer) error {
		appele = true
		return nil
	})
	h := servir(e)
	for _, c := range []string{"/provision", "/deployer"} {
		w := poster(h, c, url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, false)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s d'une autre origine : %d", c, w.Code)
		}
	}
	if appele || len(ecr.deploys) > 0 || audit.Len() > 0 {
		t.Fatal("écriture faite pour une requête d'une autre origine")
	}
}

func TestProvisionCible(t *testing.T) {
	e, _, _, _ := ecrituresTest(t)
	h := servir(e)
	for c, msg := range map[string]string{
		"/provision?app=inconnue&vm=1":    "absente de l&#39;inventaire",
		"/provision?app=tacct&vm=9":       "VM &#34;9&#34; absente",
		"/provision?app=tacct&vm=preprod": "en stage prod, VM preprod en stage preprod",
	} {
		w := lire(h, c)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), msg) {
			t.Fatalf("%s : %d %s", c, w.Code, w.Body.String())
		}
	}
}

func TestProvisionPlanPuisApply(t *testing.T) {
	e, _, ecr, audit := ecrituresTest(t)
	var cfgPlan provision.Config
	var apiPlan provision.API
	var apply bool
	var apiRun provision.API
	remplacerPlan(t,
		func(_ context.Context, api provision.API, cfg provision.Config, apps []inventory.App) (*provision.Plan, error) {
			apiPlan, cfgPlan = api, cfg
			if len(apps) != 1 || apps[0].Name != "tacct" {
				t.Fatalf("apps = %v", apps)
			}
			return &provision.Plan{Apps: []provision.AppPlan{{Name: "waf-tacct-1", Create: true, Fields: []provision.Change{{Key: "name", New: "waf-tacct-1"}}}}}, nil
		},
		func(_ context.Context, api provision.API, _ provision.Config, _ []inventory.App, a bool, w io.Writer) error {
			apiRun, apply = api, a
			fmt.Fprintln(w, "écritures faites ; valeur \"https://secret.example.org\"")
			return nil
		})
	h := servir(e)
	w := lire(h, "/provision?app=tacct&vm=1")
	b := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(b, "waf-tacct-1 : création") || !strings.Contains(b, `name="confirmation"`) || !strings.Contains(b, "<code>alice</code>") {
		t.Fatalf("page de plan : %d %s", w.Code, b)
	}
	if _, ok := apiPlan.(lectureSeule); !ok {
		t.Fatalf("plan calculé sans la garde de lecture : %T", apiPlan)
	}
	if cfgPlan.VM != "1" || cfgPlan.ServerUUID != "srv1" || cfgPlan.DestinationUUID != "dst1" {
		t.Fatalf("config du plan : %+v", cfgPlan)
	}

	w = poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tac"}}, true)
	if w.Code != http.StatusBadRequest || apply || audit.Len() > 0 {
		t.Fatalf("confirmation fausse : %d, apply %v", w.Code, apply)
	}

	lire(h, "/provision?app=tacct&vm=1")
	w = poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusOK || !apply {
		t.Fatalf("apply : %d, apply %v", w.Code, apply)
	}
	if le, ok := apiRun.(lectureEcriture); !ok || le.ecr != provision.API(ecr) {
		t.Fatalf("apply sans lecture par le jeton de lecture et écriture par celui d'écriture : %T", apiRun)
	}
	var l map[string]any
	if err := json.Unmarshal(audit.Bytes(), &l); err != nil {
		t.Fatalf("ligne d'audit : %v : %s", err, audit.String())
	}
	if l["kind"] != "audit" || l["operateur"] != "alice" || l["action"] != "provision" || l["ressource"] != "waf-tacct-1" || l["resultat"] != "ok" {
		t.Fatalf("ligne d'audit : %v", l)
	}
	if strings.Contains(audit.String(), "secret.example.org") {
		t.Fatal("sortie de provision dans le journal")
	}
}

func TestProvisionSansChangement(t *testing.T) {
	e, _, _, _ := ecrituresTest(t)
	remplacerPlan(t, func(context.Context, provision.API, provision.Config, []inventory.App) (*provision.Plan, error) {
		return &provision.Plan{Apps: []provision.AppPlan{{Name: "waf-tacct-1", UUID: "u"}}}, nil
	}, nil)
	w := lire(servir(e), "/provision?app=tacct&vm=1")
	if strings.Contains(w.Body.String(), "<form") || !strings.Contains(w.Body.String(), "Aucun changement") {
		t.Fatalf("plan vide confirmable : %s", w.Body.String())
	}
}

func TestProvisionEnCours(t *testing.T) {
	e, _, _, audit := ecrituresTest(t)
	appele := false
	remplacerPlan(t, planCreation, func(context.Context, provision.API, provision.Config, []inventory.App, bool, io.Writer) error {
		appele = true
		return nil
	})
	h := servir(e)
	lire(h, "/provision?app=tacct&vm=1")
	e.mu.Lock()
	defer e.mu.Unlock()
	w := poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusConflict || appele || audit.Len() > 0 {
		t.Fatalf("écriture concurrente : %d, appelé %v", w.Code, appele)
	}
}

func TestDeployer(t *testing.T) {
	e, _, ecr, audit := ecrituresTest(t)
	h := servir(e)
	w := lire(h, "/deployer?app=tacct&vm=1&force=oui")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "uuid-tacct") || !strings.Contains(w.Body.String(), `name="force" value="oui"`) {
		t.Fatalf("page de déploiement : %d %s", w.Code, w.Body.String())
	}
	if len(ecr.deploys) > 0 {
		t.Fatal("GET a déployé")
	}
	w = poster(h, "/deployer", url.Values{"app": {"tacct"}, "vm": {"1"}, "force": {"oui"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusOK || len(ecr.deploys) != 1 || ecr.deploys[0] != "uuid-tacct force=true" {
		t.Fatalf("déploiement : %d %v", w.Code, ecr.deploys)
	}
	var l map[string]any
	if err := json.Unmarshal(audit.Bytes(), &l); err != nil || l["action"] != "deployer" || l["force"] != true || l["operateur"] != "alice" {
		t.Fatalf("ligne d'audit : %v %v", l, err)
	}
}

func TestDeployerRessourceAbsente(t *testing.T) {
	e, lec, ecr, _ := ecrituresTest(t)
	lec.apps = nil
	w := poster(servir(e), "/deployer", url.Values{"app": {"waf-pilote"}, "vm": {"preprod"}, "confirmation": {"waf-pilote"}}, true)
	if w.Code != http.StatusBadGateway || len(ecr.deploys) > 0 || !strings.Contains(w.Body.String(), "provision d&#39;abord") {
		t.Fatalf("ressource absente : %d %v %s", w.Code, ecr.deploys, w.Body.String())
	}
}

func TestDeployerEchecJournalise(t *testing.T) {
	e, _, ecr, audit := ecrituresTest(t)
	ecr.err = &coolify.HTTPError{Method: "POST", Path: "/api/v1/deploy", Status: 500, Body: "corps"}
	w := poster(servir(e), "/deployer", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	var l map[string]any
	_ = json.Unmarshal(audit.Bytes(), &l)
	if w.Code != http.StatusBadGateway || l["resultat"] != "echec" || l["erreur"] != "Coolify POST /api/v1/deploy : HTTP 500" {
		t.Fatalf("échec : %d %v", w.Code, l)
	}
}

func TestNouvellesEcritures(t *testing.T) {
	base := Config{CoolifyURL: "https://coolify.example.org", CoolifyToken: "lecture", Provision: &Provision{Project: "p", GithubApp: "g", VMs: map[string]ProvisionVM{"1": {Server: "s", Destination: "d"}}}}
	if e, err := NouvellesEcritures(base, env(nil), io.Discard); e != nil || err != nil {
		t.Fatalf("sans jeton : %v %v", e, err)
	}
	sansProv := base
	sansProv.Provision = nil
	if _, err := NouvellesEcritures(sansProv, env(map[string]string{EnvTokenEcriture: "x"}), io.Discard); err == nil {
		t.Fatal("jeton sans WAF_OPS_PROVISION accepté")
	}
	if _, err := NouvellesEcritures(base, env(map[string]string{EnvTokenEcriture: "x", EnvOAuth2URL: "http://auth.example.org/oauth2/auth"}), io.Discard); err == nil {
		t.Fatal("oauth2-proxy en http accepté")
	}
	e, err := NouvellesEcritures(base, env(map[string]string{EnvTokenEcriture: "x"}), io.Discard)
	if err != nil || e == nil {
		t.Fatalf("config valide : %v", err)
	}
	if v := e.Identite.(*identite.Verificateur); v.URL != defautOAuth2URL || v.Cookie != defautCookie {
		t.Fatalf("identité : %+v", v)
	}
}

func TestProvisionPlanChange(t *testing.T) {
	e, _, _, audit := ecrituresTest(t)
	appele := false
	remplacerPlan(t, planCreation, func(context.Context, provision.API, provision.Config, []inventory.App, bool, io.Writer) error {
		appele = true
		return nil
	})
	h := servir(e)
	lire(h, "/provision?app=tacct&vm=1")
	computePlan = func(context.Context, provision.API, provision.Config, []inventory.App) (*provision.Plan, error) {
		return &provision.Plan{Apps: []provision.AppPlan{{Name: "waf-tacct-1", UUID: "u", Fields: []provision.Change{{Key: "domains", Old: "a", New: "b"}}}}}, nil
	}
	w := poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusConflict || appele || audit.Len() > 0 {
		t.Fatalf("plan changé appliqué : %d, appelé %v", w.Code, appele)
	}
	if !strings.Contains(w.Body.String(), "domains : a -&gt; b") {
		t.Fatalf("nouveau plan non affiché : %s", w.Body.String())
	}
	w = poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusOK || !appele {
		t.Fatalf("nouveau plan reconfirmé : %d, appelé %v", w.Code, appele)
	}
}

func TestProvisionSansPlanVu(t *testing.T) {
	e, _, _, audit := ecrituresTest(t)
	appele := false
	remplacerPlan(t, planCreation, func(context.Context, provision.API, provision.Config, []inventory.App, bool, io.Writer) error {
		appele = true
		return nil
	})
	h := servir(e)
	w := poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusConflict || appele || audit.Len() > 0 {
		t.Fatalf("POST sans plan affiché : %d, appelé %v", w.Code, appele)
	}
	maintenant := e.Maintenant()
	lire(h, "/provision?app=tacct&vm=1")
	e.Maintenant = func() time.Time { return maintenant.Add(dureePlan + time.Second) }
	w = poster(h, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusConflict || appele {
		t.Fatalf("plan affiché trop ancien : %d, appelé %v", w.Code, appele)
	}
	e2, _, _, _ := ecrituresTest(t)
	h2 := servir(e2)
	e2.Identite = fauxOperateur{user: "bob"}
	lire(h2, "/provision?app=tacct&vm=1")
	e2.Identite = fauxOperateur{user: "alice"}
	w = poster(h2, "/provision", url.Values{"app": {"tacct"}, "vm": {"1"}, "confirmation": {"tacct"}}, true)
	if w.Code != http.StatusConflict || appele {
		t.Fatalf("plan vu par un autre opérateur : %d, appelé %v", w.Code, appele)
	}
}

func TestSourceStricte(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, inventoryCache), []byte(testInventory), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{State: state, Etc: "../..", Inventaire: filepath.Join(t.TempDir(), "absent.yaml")}
	if _, _, err := SourceStricte(cfg)(context.Background()); err == nil {
		t.Fatal("écriture sur l'inventaire en cache")
	}
	if _, _, err := SourceConfig(cfg)(context.Background()); err != nil {
		t.Fatalf("lecture sans le repli du cache : %v", err)
	}
}
