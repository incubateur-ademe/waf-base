package ops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/api"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/ghaudit"
)

func lireExemple(t *testing.T, nom string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../tests/exemple-tacct", nom))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStatutPage(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	d.Now = func() time.Time { return now }
	team := d.Coolify.(fakeTeam)
	team.envs = append(team.envs, shared(t, "FORCE_DETECTION_WAF_PILOTE", "2026-12-02T12:00:00Z", false))
	d.Coolify = team
	dep := ghaudit.Depot{
		Repo: "incubateur-ademe/waf-pilote", Branche: "main", Dossier: "waf", Commit: strings.Repeat("a", 40),
		Fichiers: map[string][]byte{"waf.yaml": lireExemple(t, "waf.yaml"), "coraza/before.conf": lireExemple(t, "coraza/before.conf")},
		PR:       &ghaudit.PR{Numero: 42, URL: "https://github.com/incubateur-ademe/waf-pilote/pull/42", Titre: "<script>alert(1)</script>", Auteur: "dev", Date: now},
	}
	if err := writeDepots(cfg.State, now, map[string]ghaudit.Depot{"waf-pilote": dep}); err != nil {
		t.Fatal(err)
	}
	e := Etat{
		Controle: EtatControle{A: now, Ecarts: []string{"waf-pilote : règles du firewall à revoir"}},
		Taches: map[string]EtatTache{TacheGitHub: {A: now, Ecarts: []string{
			"incubateur-ademe/waf-pilote : CODEOWNERS absent",
			"incubateur-ademe/inconnu : dépôt hors inventaire",
		}}},
	}
	p, err := Statut(context.Background(), cfg, d, e)
	if err != nil {
		t.Fatal(err)
	}
	var pilote *VueApp
	for i := range p.Apps {
		if p.Apps[i].Nom == "waf-pilote" {
			pilote = &p.Apps[i]
		}
	}
	if pilote == nil {
		t.Fatalf("waf-pilote absent : %+v", p.Apps)
	}
	if pilote.Mode != "force" || !pilote.Echeance.Equal(time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)) || pilote.Lock != "posée" {
		t.Fatalf("mode %q jusqu'au %v, LOCK %q", pilote.Mode, pilote.Echeance, pilote.Lock)
	}
	if len(pilote.Ecarts) != 2 || len(p.Autres) != 1 || !strings.Contains(p.Autres[0], "inconnu") {
		t.Fatalf("écarts de l'app %q, non rattachés %q", pilote.Ecarts, p.Autres)
	}
	if len(pilote.VMs) != 1 || pilote.VMs[0].Servi != attendObs {
		t.Fatalf("VM du stage : %+v", pilote.VMs)
	}
	dv := pilote.Depot
	if dv == nil || len(dv.Zones) != 1 || dv.Zones[0].Name != "tuiles" || len(dv.Exclusions) != 3 || !strings.Contains(dv.Exclusions[2].Raison, "ProConnect") {
		t.Fatalf("dépôt : %+v", dv)
	}
	var b bytes.Buffer
	if err := RenderStatut(&b, p); err != nil {
		t.Fatal(err)
	}
	h := b.String()
	for _, want := range []string{
		`href="https://github.com/incubateur-ademe/waf-pilote/pull/42"`,
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"force jusqu'au 2026-12-02 12:00 UTC",
		"attend la pile obs",
		"aaaaaaaaaaaa",
		"<code>waf-waf-pilote-preprod</code>",
		`href="https://grafana.incubateur.ademe.fr/d/waf/waf?var-app=waf-waf-pilote-preprod&amp;var-vm=waf-preprod"`,
		"<code>waf-pilote.incubateur.ademe.dev</code></td><td>A</td><td><code>78.232.51.183</code>",
		"pas encore audité",
		"<h3>Mise en service</h3>",
		"<h2>VM</h2>",
		"<td>Ressource waf-waf-pilote-preprod</td>",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("page sans %q", want)
		}
	}
	if strings.Contains(h, "<script>") {
		t.Error("titre de PR non échappé")
	}
}

func TestStatutSansCoolifyNiDepots(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t)
	d.Coolify = fakeTeam{err: context.DeadlineExceeded}
	p, err := Statut(context.Background(), cfg, d, Etat{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Apps) == 0 || p.Apps[0].Mode != "inconnu" || p.Apps[0].Depot != nil {
		t.Fatalf("apps : %+v", p.Apps)
	}
	if !strings.Contains(strings.Join(p.Erreurs, "\n"), "mode et LOCK inconnus") {
		t.Fatalf("erreurs : %q", p.Erreurs)
	}
	if err := RenderStatut(&bytes.Buffer{}, p); err != nil {
		t.Fatal(err)
	}
}

func TestStatutModeIllisible(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t)
	d.Coolify = fakeTeam{envs: []coolify.SharedEnv{
		shared(t, "DETECTION_UNTIL_WAF_PILOTE", "", true),
		shared(t, "FORCE_DETECTION_KOYO", "demain", false),
	}}
	p, err := Statut(context.Background(), cfg, d, Etat{})
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{}
	for _, a := range p.Apps {
		modes[a.Nom] = a.Mode
	}
	if !strings.HasPrefix(modes["waf-pilote"], "illisible") || !strings.HasPrefix(modes["koyo"], "invalide") || modes["brouillon"] != "block" {
		t.Fatalf("modes : %v", modes)
	}
}

func TestStatutEcritParLaBoucle(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t, ipPP+"/32")
	audit := Tache{Nom: "audit", Periode: time.Hour, Delai: time.Minute, Run: func(context.Context, map[string]time.Time) (Rapport, map[string]time.Time, error) {
		return Rapport{Apps: 1, Ecarts: []string{"waf-pilote : règle du firewall retirée"}}, nil, nil
	}}
	o := &Runner{Cfg: cfg, Deps: d, Pulse: &fakePulse{}, Logf: t.Logf}
	o.Passage(context.Background())
	if _, err := os.Stat(filepath.Join(cfg.State, indexFile)); err == nil {
		t.Fatal("index.html écrit sans audit")
	}
	o.Taches = []Tache{audit}
	o.Passage(context.Background())
	b, err := os.ReadFile(filepath.Join(cfg.State, indexFile))
	if err != nil {
		t.Fatalf("index.html absent après l'audit : %v", err)
	}
	if !strings.Contains(string(b), "audit : waf-pilote : règle du firewall retirée") {
		t.Fatal("page sans l'écart de l'audit")
	}
	r, err := api.LireReleve(filepath.Join(cfg.State, wafsFile))
	if err != nil || len(r.Items) == 0 {
		t.Fatalf("relevé des WAF après l'audit : %+v, %v", r, err)
	}
}

func TestStatutReecritQuandLInventaireChange(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t, ipPP+"/32")
	audits := 0
	o := &Runner{Cfg: cfg, Deps: d, Pulse: &fakePulse{}, Logf: t.Logf, Taches: []Tache{{Nom: "audit", Periode: time.Hour, Delai: time.Minute, Run: func(context.Context, map[string]time.Time) (Rapport, map[string]time.Time, error) {
		audits++
		return Rapport{}, nil, nil
	}}}}
	o.Passage(context.Background())
	releve := filepath.Join(cfg.State, wafsFile)
	if err := os.Remove(releve); err != nil {
		t.Fatal(err)
	}
	o.Passage(context.Background())
	if _, err := os.Stat(releve); err == nil {
		t.Fatal("relevé réécrit sans changement d'inventaire")
	}
	b, err := os.ReadFile(cfg.Inventaire)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Inventaire, []byte(strings.ReplaceAll(string(b), "waf-pilote", "waf-nouveau")), 0o600); err != nil {
		t.Fatal(err)
	}
	o = &Runner{Cfg: cfg, Deps: d, Pulse: &fakePulse{}, Logf: t.Logf, Taches: o.Taches}
	o.Passage(context.Background())
	r, err := api.LireReleve(releve)
	if err != nil || !slices.ContainsFunc(r.Items, func(w api.Waf) bool { return w.App == "waf-nouveau" }) {
		t.Fatalf("relevé sans la nouvelle app : %+v, %v", r.Items, err)
	}
	if audits != 1 {
		t.Fatalf("audit lancé %d fois", audits)
	}
}

func TestStatutLiensEcritures(t *testing.T) {
	cfg := testCfg(t)
	d, _ := pilotDeps(t)
	d.Coolify = fakeTeam{err: context.DeadlineExceeded}
	for _, actif := range []bool{false, true} {
		cfg.Ecritures = actif
		p, err := Statut(context.Background(), cfg, d, Etat{})
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := RenderStatut(&b, p); err != nil {
			t.Fatal(err)
		}
		lien := strings.Contains(b.String(), `href="provision?app=waf-pilote&amp;vm=preprod"`) && strings.Contains(b.String(), `href="deployer?app=waf-pilote&amp;vm=preprod"`)
		if lien != actif {
			t.Fatalf("écritures %v : liens %v", actif, lien)
		}
	}
}
