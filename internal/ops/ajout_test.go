package ops

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/incubateur-ademe/waf-base/internal/lint"
	"github.com/incubateur-ademe/waf-base/internal/policy"
)

func sourceTest(t *testing.T) ([]byte, map[string]bool) {
	t.Helper()
	raw := []byte(testInventory)
	pol, err := policy.Load("../../policy")
	if err != nil {
		t.Fatal(err)
	}
	platforms := map[string]bool{}
	for k := range pol.Origines {
		platforms[k] = true
	}
	return raw, platforms
}

func TestPreparerAjout(t *testing.T) {
	raw, platforms := sourceTest(t)
	d := Demande{Nom: "mon-app", Repo: "incubateur-ademe/mon-app", Plateforme: "scalingo", Stage: "prod", Hosts: "mon-app.ademe.fr\nWWW.mon-app.ademe.fr", Canonical: "mon-app.ademe.fr", Edge: "aucun", HostHeader: "upstream"}
	v := PreparerAjout(raw, platforms, d)
	if !v.Pret || len(v.Erreurs) > 0 {
		t.Fatalf("refusée : %q", v.Erreurs)
	}
	for _, want := range []string{"  mon-app:\n", "    hosts: [mon-app.ademe.fr, www.mon-app.ademe.fr]\n", "    canonical: mon-app.ademe.fr\n", "    host_header: upstream\n", "    crs_plugins: []\n", "    live: false\n"} {
		if !strings.Contains(v.Bloc, want) {
			t.Errorf("bloc sans %q :\n%s", want, v.Bloc)
		}
	}
	if strings.Contains(v.Bloc, "stage:") || strings.Contains(v.Bloc, "edge") {
		t.Errorf("bloc avec un champ par défaut :\n%s", v.Bloc)
	}
	if len(v.VMs) != 1 || v.VMs[0].Ressource != "waf-mon-app-1" || v.Suffixe != "MON_APP" {
		t.Errorf("VM %+v, suffixe %q", v.VMs, v.Suffixe)
	}
	if len(v.Changelog) != 1 || v.Changelog[0].Fichier != "scaleway/waf-1/CHANGELOG.md" {
		t.Errorf("CHANGELOG : %+v", v.Changelog)
	} else {
		for _, want := range []string{"- Ajout de l'app `mon-app` (stage `prod`", "hosts `mon-app.ademe.fr`, `www.mon-app.ademe.fr`", "ressource `waf-mon-app-1`", "`wafgen provision --app mon-app --apply` avec `WAF_OPS_VM=1`", "`UPSTREAM_MON_APP`", "`LOCK_MON_APP`"} {
			if !strings.Contains(v.Changelog[0].Texte, want) {
				t.Errorf("entrée sans %q : %s", want, v.Changelog[0].Texte)
			}
		}
	}
	if len(v.DNS) != 2 || v.DNS[0].Valeur != v.VMs[0].IP || len(v.Fichiers) != len(kit) {
		t.Errorf("DNS %+v, %d fichiers", v.DNS, len(v.Fichiers))
	}

	d.Stage, d.Edge, d.EdgeZones = "preprod", "cloudflare", "ademe.fr"
	v = PreparerAjout(raw, platforms, d)
	if !v.Pret || !strings.Contains(v.Bloc, "    stage: preprod\n") || !strings.Contains(v.Bloc, "    edge_zones: [ademe.fr]\n") || v.VMs[0].Ressource != "waf-mon-app-preprod" || v.Changelog[0].Fichier != "scaleway/waf-preprod/CHANGELOG.md" {
		t.Fatalf("preprod cloudflare : %q\n%s", v.Erreurs, v.Bloc)
	}

	for nom, d := range map[string]Demande{
		"app existante":       {Nom: "tacct", Repo: "a/b", Plateforme: "scalingo", Stage: "prod", Hosts: "x.ademe.fr"},
		"host déjà pris":      {Nom: "autre", Repo: "a/b", Plateforme: "scalingo", Stage: "prod", Hosts: "tacct.ademe.fr"},
		"canonical hors host": {Nom: "autre", Repo: "a/b", Plateforme: "scalingo", Stage: "prod", Hosts: "x.ademe.fr", Canonical: "y.ademe.fr"},
		"zones sans edge":     {Nom: "autre", Repo: "a/b", Plateforme: "scalingo", Stage: "prod", Hosts: "x.ademe.fr", EdgeZones: "ademe.fr"},
		"nom invalide":        {Nom: "Mon_App", Repo: "a/b", Plateforme: "scalingo", Stage: "prod", Hosts: "x.ademe.fr"},
		"stage inconnu":       {Nom: "autre", Repo: "a/b", Plateforme: "scalingo", Stage: "test", Hosts: "x.ademe.fr"},
		"plateforme inconnue": {Nom: "autre", Repo: "a/b", Plateforme: "heroku", Stage: "prod", Hosts: "x.ademe.fr"},
	} {
		if v := PreparerAjout(raw, platforms, d); v.Pret || len(v.Erreurs) == 0 {
			t.Errorf("%s acceptée", nom)
		}
	}
	if v := PreparerAjout(raw, platforms, Demande{}); v.Pret || len(v.Erreurs) > 0 || len(v.Plateformes) == 0 {
		t.Errorf("formulaire vide : %+v", v)
	}
}

// Le kit proposé aux startups passe le lint de la base.
func TestKitPasseLeLint(t *testing.T) {
	pol, err := policy.Load("../../policy")
	if err != nil {
		t.Fatal(err)
	}
	pl, err := lint.CRSParanoia(filepath.Join("../..", "crs", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{}
	for _, k := range kit {
		if !strings.HasPrefix(k.Chemin, "waf/") {
			continue
		}
		b, err := kitFS.ReadFile("kit/" + k.Fichier)
		if err != nil {
			t.Fatal(err)
		}
		fsys[strings.TrimPrefix(k.Chemin, "waf/")] = &fstest.MapFile{Data: b, Mode: 0o644}
	}
	if res := lint.TenantFS(fsys, pol, pl); len(res.Findings) > 0 {
		t.Fatalf("kit refusé par le lint : %v", res.Findings)
	}
}

func TestHandlerAjout(t *testing.T) {
	raw, platforms := sourceTest(t)
	h := HandlerConsole(t.TempDir(), func(context.Context) ([]byte, map[string]bool, error) { return raw, platforms, nil }, nil)
	q := url.Values{"nom": {"<script>x"}, "repo": {"a/b"}, "plateforme": {"scalingo"}, "stage": {"prod"}, "hosts": {"x.ademe.fr"}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ajout?"+q.Encode(), nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatalf("HTTP %d, CSP %q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}
	if strings.Contains(body, "<script>") || !strings.Contains(body, "Demande refusée") {
		t.Fatalf("nom non échappé ou accepté :\n%s", body)
	}
	for plateforme, want := range map[string]string{"scalingo": "verrou Scalingo", "vm": "par le moyen de la plateforme <code>vm</code>"} {
		q := url.Values{"nom": {"mon-app"}, "repo": {"a/b"}, "plateforme": {plateforme}, "stage": {"preprod"}, "hosts": {"x.ademe.fr"}}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ajout?"+q.Encode(), nil))
		if !strings.Contains(rec.Body.String(), want) || !strings.Contains(rec.Body.String(), "waf-mon-app-preprod") || !strings.Contains(rec.Body.String(), "<code>scaleway/waf-preprod/CHANGELOG.md</code>") {
			t.Errorf("%s : page sans %q", plateforme, want)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ajout", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST : HTTP %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/autre", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/autre : HTTP %d", rec.Code)
	}
}
