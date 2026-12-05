package ops

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChargerStatut(t *testing.T) {
	for _, c := range []struct {
		addr, url string
		ok        bool
	}{
		{"", "", true},
		{":3000", "https://statut.waf.ops.incubateur.ademe.dev/", true},
		{":3000", "", false},
		{"", "https://statut.waf.ops.incubateur.ademe.dev/", false},
		{"3000", "https://statut.waf.ops.incubateur.ademe.dev/", false},
		{":3000", "http://statut.waf.ops.incubateur.ademe.dev/", false},
		{":3000", "https://u:p@statut.waf.ops.incubateur.ademe.dev/", false},
	} {
		env := map[string]string{EnvStatutAddr: c.addr, EnvStatutURL: c.url}
		o := chargerOptionnelles(func(k string) string { return env[k] }, FGP{}, t.TempDir())
		_, ko := o.Erreurs[TacheStatut]
		if ko == c.ok {
			t.Errorf("%q %q : erreur %v, attendu ok=%v", c.addr, c.url, o.Erreurs[TacheStatut], c.ok)
		}
		if c.ok && (o.StatutAddr != c.addr || o.StatutURL != c.url) {
			t.Errorf("%q %q : lu %q %q", c.addr, c.url, o.StatutAddr, o.StatutURL)
		}
	}
}

func TestHandlerStatut(t *testing.T) {
	dir := t.TempDir()
	h := HandlerStatut(dir)
	get := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	if w := get(http.MethodGet, "/"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("avant le premier audit : HTTP %d", w.Code)
	}
	if err := os.WriteFile(filepath.Join(dir, indexFile), []byte("<p>statut</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{etatFile, depotsFile, "acme-1.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w := get(http.MethodGet, "/")
	if w.Code != http.StatusOK || w.Body.String() != "<p>statut</p>" {
		t.Fatalf("GET / : HTTP %d, %q", w.Code, w.Body.String())
	}
	for k, v := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Content-Type": "text/html; charset=utf-8"} {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s : %q", k, got)
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("CSP : %q", w.Header().Get("Content-Security-Policy"))
	}
	if w := get(http.MethodHead, "/"); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("HEAD / : HTTP %d, %d octets", w.Code, w.Body.Len())
	}
	for _, p := range []string{"/index.html", "/etat.json", "/waf.json", "/acme-1.json", "/../etat.json", "/x/"} {
		if w := get(http.MethodGet, p); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("GET %s : HTTP %d, %q", p, w.Code, w.Body.String())
		}
	}
	if w := get(http.MethodPost, "/"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / : HTTP %d", w.Code)
	}
}

func TestGardeStatut(t *testing.T) {
	for _, c := range []struct {
		code          int
		ecarts, notes int
	}{
		{http.StatusOK, 1, 0},
		{http.StatusUnauthorized, 0, 0},
		{http.StatusForbidden, 0, 0},
		{http.StatusFound, 0, 1},
		{http.StatusBadGateway, 0, 1},
	} {
		var cookie string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie = r.Header.Get("Cookie")
			if c.code == http.StatusFound {
				http.Redirect(w, r, "/ailleurs", c.code)
				return
			}
			w.WriteHeader(c.code)
		}))
		var r Rapport
		GardeStatut(context.Background(), srv.Client(), srv.URL+"/", &r)
		srv.Close()
		if len(r.Ecarts) != c.ecarts || len(r.Notes) != c.notes {
			t.Errorf("HTTP %d : écarts %v, notes %v", c.code, r.Ecarts, r.Notes)
		}
		if cookie != "" {
			t.Errorf("HTTP %d : cookie envoyé", c.code)
		}
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	u := srv.URL + "/"
	srv.Close()
	var r Rapport
	GardeStatut(context.Background(), nil, u, &r)
	if len(r.Ecarts) != 0 || len(r.Notes) != 1 {
		t.Errorf("injoignable : écarts %v, notes %v", r.Ecarts, r.Notes)
	}
}
