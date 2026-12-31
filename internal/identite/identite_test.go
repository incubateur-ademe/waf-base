package identite

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func banc(t *testing.T) (*Verificateur, *atomic.Int32, *string) {
	var appels atomic.Int32
	recu := new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appels.Add(1)
		*recu = r.Header.Get("Cookie")
		switch r.Header.Get("Cookie") {
		case "_oauth2_proxy_ops=bon", "_oauth2_proxy_ops_0=morceau; _oauth2_proxy_ops_1=suite":
			w.Header().Set("X-Auth-Request-User", "alice")
			w.WriteHeader(202)
		case "_oauth2_proxy_ops=equipes":
			w.Header().Set("X-Auth-Request-User", "alice")
			w.Header().Add("X-Auth-Request-Groups", "incubateur-ademe, incubateur-ademe:ngc-admin")
			w.Header().Add("X-Auth-Request-Groups", "autre:secops")
			w.WriteHeader(202)
		case "_oauth2_proxy_ops=bizarre":
			w.Header().Set("X-Auth-Request-User", "<script>")
			w.WriteHeader(202)
		case "_oauth2_proxy_ops=panne":
			w.WriteHeader(500)
		default:
			w.WriteHeader(401)
		}
	}))
	t.Cleanup(srv.Close)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	v := &Verificateur{URL: srv.URL, Cookie: "_oauth2_proxy_ops", HTTP: srv.Client(), Duree: time.Minute, Maintenant: func() time.Time { return now }}
	return v, &appels, recu
}

func requete(cookie, entete string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	if entete != "" {
		r.Header.Set("X-Auth-Request-User", entete)
	}
	return r
}

func TestSessionValide(t *testing.T) {
	v, appels, recu := banc(t)
	u, err := v.Operateur(context.Background(), requete("autre=x; _oauth2_proxy_ops=bon; _oauth2_proxy_gh=y", ""))
	if err != nil || u != "alice" {
		t.Fatal(u, err)
	}
	if *recu != "_oauth2_proxy_ops=bon" {
		t.Fatalf("cookies transmis : %q", *recu)
	}
	v.Operateur(context.Background(), requete("_oauth2_proxy_ops=bon", ""))
	if appels.Load() != 1 {
		t.Fatalf("%d appels, cache inopérant", appels.Load())
	}
}

func TestCookieDecoupe(t *testing.T) {
	v, _, _ := banc(t)
	if u, err := v.Operateur(context.Background(), requete("_oauth2_proxy_ops_0=morceau; _oauth2_proxy_ops_1=suite; _oauth2_proxy_ops_x=z", "")); err != nil || u != "alice" {
		t.Fatal(u, err)
	}
}

func TestEnteteForgeSansCookie(t *testing.T) {
	v, appels, _ := banc(t)
	if _, err := v.Operateur(context.Background(), requete("", "alice")); !errors.Is(err, ErrNonConnecte) || appels.Load() != 0 {
		t.Fatal(err)
	}
	if _, err := v.Operateur(context.Background(), requete("_oauth2_proxy_ops=faux", "alice")); !errors.Is(err, ErrNonConnecte) {
		t.Fatal(err)
	}
}

func TestReponsesAnormales(t *testing.T) {
	v, _, _ := banc(t)
	for _, c := range []string{"_oauth2_proxy_ops=bizarre", "_oauth2_proxy_ops=panne"} {
		if _, err := v.Operateur(context.Background(), requete(c, "")); err == nil || errors.Is(err, ErrNonConnecte) {
			t.Errorf("%s : %v", c, err)
		}
	}
}

func TestExpirationDuCache(t *testing.T) {
	v, appels, _ := banc(t)
	now := v.Maintenant()
	v.Operateur(context.Background(), requete("_oauth2_proxy_ops=bon", ""))
	v.Maintenant = func() time.Time { return now.Add(2 * time.Minute) }
	v.Operateur(context.Background(), requete("_oauth2_proxy_ops=bon", ""))
	if appels.Load() != 2 {
		t.Fatalf("%d appels", appels.Load())
	}
}

func TestGroupes(t *testing.T) {
	v, appels, _ := banc(t)
	r := requete("_oauth2_proxy_ops=equipes", "mallory")
	r.Header.Set("X-Auth-Request-Groups", "incubateur-ademe:secops")
	attendu := []string{"incubateur-ademe", "incubateur-ademe:ngc-admin", "autre:secops"}
	for range 2 {
		id, err := v.Lire(context.Background(), r)
		if err != nil || id.User != "alice" || !slices.Equal(id.Groupes, attendu) {
			t.Fatal(id, err)
		}
	}
	if appels.Load() != 1 {
		t.Fatalf("%d appels", appels.Load())
	}
	if id, err := v.Lire(context.Background(), requete("_oauth2_proxy_ops=bon", "")); err != nil || id.Groupes != nil {
		t.Fatal(id, err)
	}
}
