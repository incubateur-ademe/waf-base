package coolify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRoutes(t *testing.T) {
	ok := []struct{ m, p string }{
		{"GET", "/api/v1/applications"},
		{"GET", "/api/v1/applications/abc123"},
		{"GET", "/api/v1/applications/abc123/envs"},
		{"GET", "/api/v1/applications/abc123/destinations"},
		{"GET", "/api/v1/destinations/d1"},
		{"GET", "/api/v1/github-apps"},
		{"GET", "/api/v1/team/envs"},
		{"GET", "/api/v1/servers/s1/envs"},
		{"POST", "/api/v1/applications/private-github-app"},
		{"PATCH", "/api/v1/applications/abc123"},
		{"PATCH", "/api/v1/applications/abc123/envs/bulk"},
		{"POST", "/api/v1/team/envs"},
		{"POST", "/api/v1/deploy"},
	}
	for _, r := range ok {
		if !Allowed(r.m, r.p) {
			t.Errorf("%s %s refusée", r.m, r.p)
		}
	}
	ko := []struct{ m, p string }{
		{"DELETE", "/api/v1/applications/abc123"},
		{"DELETE", "/api/v1/applications/abc123/envs/env42"},
		{"GET", "/api/v1/deploy"},
		{"POST", "/api/v1/applications/abc123/start"},
		{"PATCH", "/api/v1/team/envs/12"},
		{"POST", "/api/v1/team/envs/12"},
		{"DELETE", "/api/v1/team/envs/12"},
		{"DELETE", "/api/v1/applications/abc123/envs"},
		{"GET", "/api/v1/applications/../servers"},
		{"POST", "/api/v1/servers/s1/envs"},
	}
	for _, r := range ko {
		if Allowed(r.m, r.p) {
			t.Errorf("%s %s acceptée", r.m, r.p)
		}
	}
}

func TestJetonEnEnTeteSeulement(t *testing.T) {
	const token = "1|jeton-de-test-tres-secret"
	var auth, query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		query = r.URL.RawQuery
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"refus pour ` + token + `","errors":{"x":["` + strings.Repeat("a", 1000) + `"]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	err = c.UpdateApplication(context.Background(), "abc", map[string]any{"x": 1})
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 422 {
		t.Fatalf("erreur = %v", err)
	}
	if auth != "Bearer "+token || query != "" {
		t.Fatalf("Authorization = %q, query = %q", auth, query)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("jeton dans l'erreur : %v", err)
	}
	if len(he.Body) > maxErrLen+4 {
		t.Fatalf("corps non tronqué : %d octets", len(he.Body))
	}
}

func erreurHTTP(t *testing.T, token, body string) (*HTTPError, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c, err := New(srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	err = c.UpdateApplication(context.Background(), "abc", map[string]any{"x": 1})
	var he *HTTPError
	if !errors.As(err, &he) {
		t.Fatalf("erreur = %v", err)
	}
	return he, err
}

func TestConflitsDeDomaine(t *testing.T) {
	long := strings.Repeat("x", 400)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"message":"Domain conflicts detected. ` + long + `","conflicts":[` +
			`{"domain":"a.example.org","resource_name":"waf-a-1","resource_uuid":"u1","resource_type":"application","message":"m"},` +
			`{"domain":"a.example.org","resource_name":"another resource","resource_uuid":null,"resource_type":"service","message":"m"}]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "1|jeton")
	if err != nil {
		t.Fatal(err)
	}
	err = c.UpdateApplication(context.Background(), "abc", map[string]any{"domains": "https://a.example.org"})
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 409 || len(he.Conflicts) != 2 {
		t.Fatalf("erreur = %v, conflits = %+v", err, he)
	}
	if c0 := he.Conflicts[0]; c0.ResourceUUID == nil || *c0.ResourceUUID != "u1" || c0.ResourceName != "waf-a-1" || c0.Domain != "a.example.org" {
		t.Fatalf("premier conflit : %+v", c0)
	}
	if he.Conflicts[1].ResourceUUID != nil {
		t.Fatalf("conflit masqué avec un uuid : %+v", he.Conflicts[1])
	}
}

func TestJetonAChevalDeLaTroncature(t *testing.T) {
	const token = "1|jeton-de-test-tres-secret"
	for _, start := range []int{285, 290, 295, 299} {
		body := strings.Repeat("a", start-1) + "  \n\t " + token + " " + strings.Repeat("b", 500)
		he, err := erreurHTTP(t, token, body)
		if strings.Contains(err.Error(), token[:8]) {
			t.Fatalf("jeton coupé à l'octet %d, préfixe dans l'erreur : %v", start, err)
		}
		if len(he.Body) > maxErrLen+len("…") {
			t.Fatalf("corps non tronqué : %d octets", len(he.Body))
		}
	}
}

func TestTroncatureSurUneRune(t *testing.T) {
	he, _ := erreurHTTP(t, "1|jeton-de-test-tres-secret", strings.Repeat("a", maxErrLen-1)+strings.Repeat("é", 50))
	if !utf8.ValidString(he.Body) {
		t.Fatalf("rune coupée : %q", he.Body[len(he.Body)-8:])
	}
	if !strings.HasSuffix(he.Body, "…") {
		t.Fatalf("troncature non signalée : %q", he.Body)
	}
}

func TestURL(t *testing.T) {
	for _, u := range []string{"ftp://x", "https://x/api", "https://u:p@x", "x", "http://ops.example.org", "http://51.15.20.30:8000", "http://localhost:8000"} {
		if _, err := New(u, "t"); err == nil {
			t.Errorf("%s acceptée", u)
		}
	}
	if _, err := New("https://ops.example.org/", ""); err == nil {
		t.Error("jeton vide accepté")
	}
	for _, u := range []string{"https://ops.example.org", "http://127.0.0.1:8000", "http://[::1]:8000"} {
		if _, err := New(u, "t"); err != nil {
			t.Errorf("%s refusée : %v", u, err)
		}
	}
}

func TestStr(t *testing.T) {
	var e struct {
		A Str `json:"a"`
		B Str `json:"b"`
		C Str `json:"c"`
	}
	if err := json.Unmarshal([]byte(`{"a":null,"b":"x"}`), &e); err != nil {
		t.Fatal(err)
	}
	if !e.A.Set || !e.A.Null || !e.B.Set || e.B.Value != "x" || e.C.Set {
		t.Fatalf("%+v", e)
	}
}

func TestCreateTeamEnvSansCorpsDErreur(t *testing.T) {
	const token = "1|jeton-de-test-tres-secret"
	const secret = "secret-genere-0123456789abcdefABCDEF_-xyz"
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/team/envs" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"SQLSTATE[23505]: insert into shared_environment_variables (key, value) values (EDGE_SECRET_X, ` + secret + `)"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	err = c.CreateTeamEnv(context.Background(), SharedEnvWrite{Key: "EDGE_SECRET_X", Value: secret, Comment: "c"})
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 500 {
		t.Fatalf("erreur : %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "SQLSTATE") {
		t.Fatalf("corps repris dans l'erreur : %v", err)
	}
	if got["key"] != "EDGE_SECRET_X" || got["value"] != secret || got["comment"] != "c" || len(got) != 3 {
		t.Fatalf("corps envoyé : %v", got)
	}
}

func TestDeploy(t *testing.T) {
	var method, path, query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, query = r.Method, r.URL.Path, r.URL.RawQuery
		_, _ = w.Write([]byte(`{"deployments":[{"message":"queued","resource_uuid":"abc","deployment_uuid":"dep1"}]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "jeton")
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.Deploy(context.Background(), "abc", true)
	if err != nil || id != "dep1" {
		t.Fatalf("Deploy = %q, %v", id, err)
	}
	if method != "POST" || path != "/api/v1/deploy" || query != "force=true&uuid=abc" {
		t.Fatalf("requête %s %s?%s", method, path, query)
	}
}
