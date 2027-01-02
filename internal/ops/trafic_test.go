package ops

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestChargerPrometheus(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if p, err := chargerPrometheus(env(nil)); p != nil || err != nil {
		t.Fatalf("absente : %v %v", p, err)
	}
	for _, m := range []map[string]string{
		{EnvPrometheusURL: "http://172.16.12.6:9090"},
		{EnvPrometheusURL: "ftp://x", EnvPrometheusUser: "waf-ops", EnvPrometheusPassword: "s3cr3t-mdp"},
		{EnvPrometheusURL: "http://u:s3cr3t-mdp@x", EnvPrometheusUser: "waf-ops", EnvPrometheusPassword: "s3cr3t-mdp"},
	} {
		_, err := chargerPrometheus(env(m))
		if err == nil || strings.Contains(err.Error(), "s3cr3t-mdp") {
			t.Errorf("%v : %v", m, err)
		}
	}
	p, err := chargerPrometheus(env(map[string]string{EnvPrometheusURL: "http://172.16.12.6:9090/", EnvPrometheusUser: "waf-ops", EnvPrometheusPassword: "mdp"}))
	if err != nil || p.URL != "http://172.16.12.6:9090" {
		t.Fatalf("%+v %v", p, err)
	}
}

const reponseProm = `{"status":"success","data":{"resultType":"vector","result":[
{"metric":{"app":"waf-tacct-1","code":"200"},"value":[1765540000,"900.4"]},
{"metric":{"app":"waf-tacct-1","code":"403"},"value":[1765540000,"50"]},
{"metric":{"app":"waf-tacct-1","code":"429"},"value":[1765540000,"10"]},
{"metric":{"app":"waf-tacct-1","code":"502"},"value":[1765540000,"39.6"]},
{"metric":{"app":"waf-tacct-1","code":"504"},"value":[1765540000,"NaN"]},
{"metric":{"code":"200"},"value":[1765540000,"7"]}
]}}`

func TestClientProm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, pw, ok := r.BasicAuth()
		if !ok || u != "waf-ops" || pw != "mdp" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/query" || r.URL.Query().Get("query") != requeteTrafic {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(reponseProm))
	}))
	defer srv.Close()
	c := ClientProm{P: Prometheus{URL: srv.URL, User: "waf-ops", Password: "mdp"}}
	got, err := c.Trafic24h(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Chiffres{Requetes: 1000, R403: 50, R429: 10, R5xx: 40}
	if len(got) != 1 || got["waf-tacct-1"] != want {
		t.Fatalf("%+v", got)
	}
	c.P.Password = "faux"
	if _, err := c.Trafic24h(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "faux") {
		t.Fatalf("mauvais mot de passe : %v", err)
	}
	if _, err := lireTrafic([]byte(`{"status":"error"}`)); err == nil {
		t.Fatal("statut error accepté")
	}
}

type fakeTrafic struct {
	c   map[string]Chiffres
	err error
}

func (f fakeTrafic) Trafic24h(context.Context) (map[string]Chiffres, error) { return f.c, f.err }

func TestStatutTrafic(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t)
	d.Trafic = fakeTrafic{c: map[string]Chiffres{"waf-waf-pilote-preprod": {Requetes: 1000, R403: 50, R5xx: 2}}}
	p, err := Statut(context.Background(), cfg, d, Etat{})
	if err != nil {
		t.Fatal(err)
	}
	lus := map[string]*Chiffres{}
	for _, a := range p.Apps {
		for _, v := range a.VMs {
			lus[a.Nom] = v.Trafic
		}
	}
	if c := lus["waf-pilote"]; c == nil || *c != (Chiffres{Requetes: 1000, R403: 50, R5xx: 2}) {
		t.Errorf("trafic de waf-pilote : %+v", c)
	}
	if c, ok := lus["koyo"]; !ok || c != nil {
		t.Errorf("trafic de koyo sans mesure : %+v, présent %v", c, ok)
	}

	d.Trafic = fakeTrafic{err: errors.New("Prometheus : HTTP 503")}
	p, err = Statut(context.Background(), cfg, d, Etat{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Erreurs) != 1 || p.Erreurs[0] != "trafic sur 24 h : Prometheus : HTTP 503" {
		t.Fatalf("erreurs %q", p.Erreurs)
	}
}
