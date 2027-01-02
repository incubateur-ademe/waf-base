package ops

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/api"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/operation"
)

const testUpstream = "https://origine-secrete.osc-fr1.scalingo.io"

func run(t *testing.T, e *Ecritures, r operation.Request) (operation.Operation, string) {
	t.Helper()
	m, log := managerTest(e)
	p, err := m.Plan(context.Background(), secops, r)
	if err != nil {
		t.Fatal(err)
	}
	op, err := m.Start(context.Background(), secops, p.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	op = finish(t, m, op.ID)
	out, err := json.Marshal([]any{p, op})
	if err != nil {
		t.Fatal(err)
	}
	return op, string(out) + log.String()
}

func TestSetUpstream(t *testing.T) {
	e, _, ecr, _ := ecrituresTest(t)
	e.Lecture, e.Cfg.Etc = ecr, "../.."
	m, log := managerTest(e)
	refused := "https://evil.example.org/secret"
	_, err := m.Plan(context.Background(), secops, request(actionSetUpstream, `{"url":"`+refused+`"}`))
	if code(err) != "invalid_params" || strings.Contains(fmt.Sprintf("%+v", err)+log.String(), "evil") {
		t.Fatalf("origine refusée : %v", err)
	}

	r := request(actionSetUpstream, `{"url":"`+testUpstream+`"}`)
	op, output := run(t, e, r)
	if op.Status != operation.Succeeded {
		t.Fatalf("%+v", op)
	}
	if len(ecr.team) != 1 || ecr.team[0].Key != "UPSTREAM_TACCT" || ecr.team[0].Value.Value != testUpstream {
		t.Fatalf("variable : %+v", ecr.team)
	}
	if strings.Contains(output, "origine-secrete") {
		t.Fatal("valeur de la variable dans le plan, l'opération ou le journal")
	}
	if _, err := m.Plan(context.Background(), secops, r); code(err) != "no_change" {
		t.Fatalf("variable existante : %v", err)
	}
}

func TestLock(t *testing.T) {
	e, _, ecr, _ := ecrituresTest(t)
	e.Lecture = ecr
	m, _ := managerTest(e)
	for _, target := range []string{"koyo", "brouillon"} {
		r := request(actionLock, `{}`)
		r.Target = target
		if _, err := m.Plan(context.Background(), secops, r); code(err) != "invalid_params" {
			t.Fatalf("%s : %v", target, err)
		}
	}
	cfg := testCfg(t)
	cfg.Stages["prod"] = true
	if err := os.MkdirAll(cfg.State, 0o700); err != nil {
		t.Fatal(err)
	}
	var etat Etat
	etat.Controle.A = e.Maintenant()
	if err := writeEtat(cfg.State, etat); err != nil {
		t.Fatal(err)
	}
	d, _ := pilotDeps(t)
	d.Coolify = ecr
	e.Refresh = func(ctx context.Context) {
		if err := refreshStatut(ctx, cfg, d); err != nil {
			t.Errorf("relevé : %v", err)
		}
	}
	if op, _ := run(t, e, request(actionLock, `{}`)); op.Status != operation.Succeeded {
		t.Fatalf("%+v", op)
	}
	if len(ecr.team) != 1 || ecr.team[0].Key != "LOCK_TACCT" || ecr.team[0].Value.Value != "2026-12-19T10:00:00Z" {
		t.Fatalf("variable : %+v", ecr.team)
	}
	r, err := api.LireReleve(filepath.Join(cfg.State, wafsFile))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(r.Items, func(w api.Waf) bool { return w.App == "tacct" })
	if i < 0 || r.Items[i].Details == nil || r.Items[i].Details.Lock != "set" {
		t.Fatalf("verrouillage absent du relevé : %+v", r.Items)
	}
}

func TestCheck(t *testing.T) {
	admit := func(http.ResponseWriter, *http.Request) {}
	refuse := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	block := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(fmt.Sprint(r.URL, r.Header), "UNION") {
			w.WriteHeader(http.StatusForbidden)
		}
	}
	redirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.String(), http.StatusMovedPermanently)
	}
	const live, draft = "tacct", "brouillon"
	for name, c := range map[string]struct {
		target    string
		status    string
		handler   http.HandlerFunc
		untrusted bool
		failed    string
	}{
		"bloque":                   {target: live, handler: block},
		"avant la mise en service": {target: draft, handler: redirect},
		"sans route avant la mise en service": {target: draft, failed: stepBenign, handler: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}},
		"certificat refusé en service": {target: live, handler: block, untrusted: true, failed: stepCertificate},
		"laisse passer":                {target: live, handler: admit, failed: stepAttack},
		"refuse tout":                  {target: live, handler: refuse, failed: stepBenign},
		"conteneur malade": {target: live, status: "running:unhealthy", failed: stepContainer, handler: func(http.ResponseWriter, *http.Request) {
			t.Error("requête envoyée à un conteneur malade")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e, lec, _, _ := ecrituresTest(t)
			lec.apps = append(lec.apps, coolify.AppSummary{UUID: "uuid-brouillon", Name: "waf-brouillon-preprod"})
			if lec.status = c.status; lec.status == "" {
				lec.status = "running:healthy"
			}
			p := newPKI(t)
			sonde, dials := sondeServerCerts(t, c.handler, p, func(*tls.ClientHelloInfo) tls.Certificate {
				return p.leafNoms(t, time.Now().Add(24*time.Hour), "tacct.ademe.fr")
			})
			if c.untrusted {
				sonde.TLS = nil
			}
			if c.target == draft {
				srv := httptest.NewServer(c.handler)
				t.Cleanup(srv.Close)
				sonde.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					*dials = append(*dials, addr)
					return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				}
			}
			e.Sonde = sonde
			r, addr := request(actionCheck, `{"vm":"1"}`), "78.232.54.148:443"
			if c.target == draft {
				r, addr = request(actionCheck, `{"vm":"preprod"}`), "78.232.51.183:80"
			}
			r.Target = c.target
			op, _ := run(t, e, r)
			if (op.Status == operation.Succeeded) != (c.failed == "") {
				t.Fatalf("%+v", op)
			}
			for _, d := range *dials {
				if d != addr {
					t.Fatalf("adresse jointe : %s", d)
				}
			}
			for _, s := range op.Steps {
				if (s.Result == operation.Failed) != (s.Name == c.failed) {
					t.Fatalf("étapes : %+v", op.Steps)
				}
				if (s.Name == stepCertificate || s.Name == stepAttack) && c.failed == "" && (s.Result == operation.Skipped) != (c.target == draft) {
					t.Fatalf("étape : %+v", s)
				}
			}
		})
	}
}
