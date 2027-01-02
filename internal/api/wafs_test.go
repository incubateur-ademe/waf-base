package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/attribution"
	"github.com/incubateur-ademe/waf-base/internal/identite"
)

type fixe[T any] struct {
	v   T
	err error
}

func (f fixe[T]) Obtenir(context.Context) (T, error) { return f.v, f.err }

func handler(groupes ...string) *Handler {
	releve := Releve{CheckedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Items: []Waf{
		{App: "waf-pilote", Stage: "preprod", Hosts: []string{}, Instances: []Instance{}, Gaps: []string{}},
		{App: "beta-back", Stage: "prod", Hosts: []string{}, Instances: []Instance{}, Gaps: []string{}},
		{App: "alpha-preprod", Stage: "preprod", Hosts: []string{}, Instances: []Instance{}, Gaps: []string{}},
	}}
	return &Handler{
		Identite: fausseIdentite{id: identite.Identite{User: "alice", Groupes: groupes}},
		Alias:    fixe[attribution.Table]{v: attribution.Table{Alias: map[string][]string{"beta-back": {"beta", "gamma"}}}},
		Startups: fixe[[]string]{v: []string{"alpha", "beta", "gamma", "vide"}},
		Wafs:     func() (Releve, error) { return releve, nil },
		Log:      slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
}

func lire(t *testing.T, h *Handler, chemin string) (int, string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.Routes().ServeHTTP(w, httptest.NewRequest("GET", chemin, nil))
	var c struct {
		Code  string `json:"code"`
		Items []Waf  `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	apps := []string{}
	for _, a := range c.Items {
		s := "-"
		if a.Startup != nil {
			s = *a.Startup
		}
		apps = append(apps, a.App+"="+s)
	}
	return w.Code, c.Code, strings.Join(apps, " ")
}

func TestWafs(t *testing.T) {
	const org = "incubateur-ademe:"
	for nom, c := range map[string]struct {
		groupes []string
		chemin  string
		statut  int
		code    string
		apps    string
	}{
		"secops":                   {[]string{org + "secops"}, "/v1/wafs", 200, "", "alpha-preprod=alpha beta-back=beta waf-pilote=-"},
		"secops, une startup":      {[]string{org + "secops"}, "/v1/wafs?startup=gamma", 200, "", "beta-back=gamma"},
		"secops, startup inconnue": {[]string{org + "secops"}, "/v1/wafs?startup=delta", 404, "not_found", ""},
		"équipe":                   {[]string{org + "alpha-admin"}, "/v1/wafs", 200, "", "alpha-preprod=alpha"},
		"équipe, alias":            {[]string{org + "gamma-admin"}, "/v1/wafs", 200, "", "beta-back=gamma"},
		"équipe sans WAF":          {[]string{org + "vide-admin"}, "/v1/wafs", 200, "", ""},
		"équipe, autre startup":    {[]string{org + "alpha-admin"}, "/v1/wafs?startup=beta", 404, "not_found", ""},
		"nom invalide":             {[]string{org + "alpha-admin"}, "/v1/wafs?startup=A/b", 422, "invalid_params", ""},
		"membre":                   {[]string{org + "alpha"}, "/v1/wafs", 403, "forbidden", ""},
		"externe":                  {[]string{org + "alpha-ext"}, "/v1/wafs", 403, "forbidden", ""},
		"admin d'une autre orga":   {[]string{"ailleurs:secops", org + "alpha"}, "/v1/wafs", 403, "forbidden", ""},
		"paramètre illisible":      {[]string{org + "secops"}, "/v1/wafs?startup=%zz", 422, "invalid_params", ""},
	} {
		statut, code, apps := lire(t, handler(c.groupes...), c.chemin)
		if statut != c.statut || code != c.code || apps != c.apps {
			t.Errorf("%s : %d %q %q", nom, statut, code, apps)
		}
	}
}

func TestWafsDetailsReservesASecops(t *testing.T) {
	for groupe, attendu := range map[string]bool{"secops": true, "alpha-admin": false} {
		h := handler("incubateur-ademe:" + groupe)
		h.Wafs = func() (Releve, error) {
			return Releve{CheckedAt: time.Now(), Fleet: &Fleet{}, Items: []Waf{{App: "alpha-preprod", Details: &Details{}}}}, nil
		}
		w := httptest.NewRecorder()
		h.Routes().ServeHTTP(w, httptest.NewRequest("GET", "/v1/wafs", nil))
		var r Releve
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Items) != 1 || (r.Items[0].Details != nil) != attendu || (r.Fleet != nil) != attendu {
			t.Errorf("%s : %s", groupe, w.Body)
		}
	}
}

func TestWafsPannes(t *testing.T) {
	casser := map[string]func(*Handler){
		"alias":    func(h *Handler) { h.Alias = fixe[attribution.Table]{err: errors.New("panne")} },
		"startups": func(h *Handler) { h.Startups = fixe[[]string]{err: errors.New("panne")} },
		"relevé":   func(h *Handler) { h.Wafs = func() (Releve, error) { return Releve{}, os.ErrNotExist } },
	}
	for nom, c := range casser {
		h := handler("incubateur-ademe:secops")
		c(h)
		if statut, code, _ := lire(t, h, "/v1/wafs"); statut != 502 || code != "upstream_unavailable" {
			t.Errorf("%s : %d %q", nom, statut, code)
		}
	}
}

func TestLireReleve(t *testing.T) {
	f := filepath.Join(t.TempDir(), "wafs.json")
	for contenu, ok := range map[string]bool{
		`{"checked_at":"2026-01-02T03:04:05Z","items":[]}`: true,
		`{"checked_at":"0001-01-01T00:00:00Z","items":[]}`: false,
		`{`: false,
	} {
		if err := os.WriteFile(f, []byte(contenu), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LireReleve(f); (err == nil) != ok {
			t.Errorf("%s : %v", contenu, err)
		}
	}
	if _, err := LireReleve(f + ".absent"); err == nil {
		t.Error("fichier absent accepté")
	}
}
