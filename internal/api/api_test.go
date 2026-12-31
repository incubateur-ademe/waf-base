package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/identite"
)

func TestDroits(t *testing.T) {
	const o = "incubateur-ademe:"
	for nom, c := range map[string]struct {
		groupes  []string
		role     string
		startups []string
	}{
		"secops":                 {[]string{"incubateur-ademe", o + "secops"}, RoleSecops, nil},
		"secops et admin":        {[]string{o + "alpha-admin", o + "secops"}, RoleSecops, []string{"alpha"}},
		"plusieurs startups":     {[]string{o + "gamma-admin", o + "fcu-pacoupa-admin", o + "gamma-admin"}, RoleTeam, []string{"fcu-pacoupa", "gamma"}},
		"admin passe avant ext":  {[]string{o + "gamma-ext", o + "beta-admin"}, RoleTeam, []string{"beta"}},
		"externe":                {[]string{"incubateur-ademe", o + "gamma", o + "gamma-ext"}, RoleNone, nil},
		"membre d'une équipe":    {[]string{"incubateur-ademe", o + "beta"}, RoleMember, nil},
		"membre sans équipe":     {[]string{"incubateur-ademe"}, RoleMember, nil},
		"autre organisation":     {[]string{"ailleurs:secops", "ailleurs:beta-admin", "incubateur-ademe"}, RoleMember, nil},
		"organisation ressemble": {[]string{"incubateur-ademe-x:secops", "secops", "beta-admin"}, RoleMember, nil},
		"admin sans startup":     {[]string{o + "-admin", o + "admin"}, RoleMember, nil},
		"secops-admin":           {[]string{o + "secops-admin"}, RoleTeam, []string{"secops"}},
	} {
		role, startups := droits(c.groupes)
		if role != c.role || !slices.Equal(startups, c.startups) || startups == nil {
			t.Errorf("%s : %s %v", nom, role, startups)
		}
	}
}

type fausseIdentite struct {
	id  identite.Identite
	err error
}

func (f fausseIdentite) Lire(context.Context, *http.Request) (identite.Identite, error) {
	return f.id, f.err
}

func (f fausseIdentite) Refresh(ctx context.Context, r *http.Request) (identite.Identite, error) {
	return f.Lire(ctx, r)
}

func appeler(t *testing.T, f fausseIdentite, methode, chemin, requestID string) (*httptest.ResponseRecorder, map[string]any) {
	r := httptest.NewRequest(methode, chemin, nil)
	if requestID != "" {
		r.Header.Set("X-Request-ID", requestID)
	}
	w := httptest.NewRecorder()
	(&Handler{Identite: f, Log: slog.New(slog.NewJSONHandler(io.Discard, nil))}).Routes().ServeHTTP(w, r)
	var corps map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &corps); err != nil {
		t.Fatalf("%s : %v", w.Body, err)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("réponse gardée en cache")
	}
	return w, corps
}

func TestMe(t *testing.T) {
	w, _ := appeler(t, fausseIdentite{id: identite.Identite{User: "alice", Groupes: []string{"incubateur-ademe:beta"}}}, "GET", "/v1/me", "abc-1")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Request-ID") != "abc-1" {
		t.Fatal(w.Code, w.Header())
	}
	if s := strings.TrimSpace(w.Body.String()); s != `{"user":"alice","role":"member","startups":[]}` {
		t.Fatal(s)
	}
}

func TestErreurs(t *testing.T) {
	bon := fausseIdentite{id: identite.Identite{User: "alice", Groupes: []string{"incubateur-ademe"}}}
	for nom, c := range map[string]struct {
		f       fausseIdentite
		methode string
		chemin  string
		statut  int
		code    string
	}{
		"sans session":    {fausseIdentite{err: identite.ErrNonConnecte}, "GET", "/v1/me", 401, "not_connected"},
		"panne":           {fausseIdentite{err: errors.New("dial tcp 10.0.0.1")}, "GET", "/v1/me", 502, "identity_unavailable"},
		"groupes absents": {fausseIdentite{id: identite.Identite{User: "alice"}}, "GET", "/v1/me", 502, "identity_unavailable"},
		"route inconnue":  {bon, "GET", "/v1/rien", 404, "not_found"},
		"mauvais verbe":   {bon, "POST", "/v1/me", 404, "not_found"},
	} {
		w, corps := appeler(t, c.f, c.methode, c.chemin, "pas valide !")
		id := w.Header().Get("X-Request-ID")
		if w.Code != c.statut || corps["code"] != c.code || corps["status"] != float64(c.statut) || corps["title"] == "" || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s : %d %v", nom, w.Code, corps)
		}
		if !idRequete.MatchString(id) || corps["request_id"] != id {
			t.Errorf("%s : request_id %q", nom, id)
		}
		if strings.Contains(w.Body.String(), "10.0.0.1") {
			t.Errorf("%s : détail interne renvoyé", nom)
		}
	}
}
