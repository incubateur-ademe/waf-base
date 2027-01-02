package ghaudit

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func commitJSON(msg, login string) string {
	author := "null"
	if login != "" {
		author = fmt.Sprintf(`{"login":%q}`, login)
	}
	return fmt.Sprintf(`[{"sha":%q,"commit":{"message":%q,"author":{"name":"Nom Git","date":"2026-11-30T10:00:00Z"}},"author":%s}]`, sha("c"), msg, author)
}

func TestDepotLu(t *testing.T) {
	f := newFake(t)
	f.repos[pilote].files["waf/coraza/after.conf"] = fakeFile{content: "# raison : faux positif\nSecRuleRemoveById 942100\n"}
	f.repos[pilote].commits = commitJSON("feat(waf): seuil à 7 (#42)", "ops1")
	_, cfg := f.start()
	_, _, depots, err := AuditDepots(context.Background(), cfg, apps(pilote, pilote))
	if err != nil {
		t.Fatal(err)
	}
	if len(depots) != 2 {
		t.Fatalf("dépôts %v", depots)
	}
	d := depots["app1"]
	if d.Commit != sha("commit") || d.Repo != pilote || len(d.Erreurs) > 0 {
		t.Fatalf("dépôt %+v", d)
	}
	if string(d.Fichiers["waf.yaml"]) != "version: 1\n" || !strings.Contains(string(d.Fichiers["coraza/after.conf"]), "942100") {
		t.Errorf("fichiers %q", d.Fichiers)
	}
	if _, ok := d.Fichiers["Dockerfile"]; ok {
		t.Error("Dockerfile lu pour la page")
	}
	if !strings.Contains(strings.Join(d.Noms, ","), "tests/attaque-sql.yaml") {
		t.Errorf("noms %q", d.Noms)
	}
	p := d.PR
	if p == nil || p.Numero != 42 || p.Titre != "feat(waf): seuil à 7" || p.Auteur != "ops1" || p.URL != "https://github.com/"+pilote+"/pull/42" || p.Date.IsZero() {
		t.Errorf("PR %+v", p)
	}
}

func TestDernierCommit(t *testing.T) {
	for _, c := range []struct {
		msg, login, titre, auteur string
		num                       int
	}{
		{"Merge pull request #7 from org/branche\n\nAjuste les exclusions", "ops1", "Ajuste les exclusions", "ops1", 7},
		{"fix: poussé hors PR", "", "fix: poussé hors PR", "Nom Git", 0},
		{"titre‮ (#12)", "ops1", "titre?", "ops1", 12},
		{"pas une PR (#0)", "ops1", "pas une PR (#0)", "ops1", 0},
	} {
		f := newFake(t)
		f.repos[pilote].commits = commitJSON(c.msg, c.login)
		_, cfg := f.start()
		_, _, depots, err := AuditDepots(context.Background(), cfg, apps(pilote))
		p := depots["app0"].PR
		if err != nil || p == nil || p.Numero != c.num || p.Titre != c.titre || p.Auteur != c.auteur {
			t.Errorf("%q : err %v, PR %+v", c.msg, err, p)
		}
		if c.num == 0 && p != nil && p.URL != "" {
			t.Errorf("%q : URL %q", c.msg, p.URL)
		}
	}
}

func TestDepotIllisible(t *testing.T) {
	f := newFake(t)
	f.repos[pilote].files["waf/coraza/config.conf"] = fakeFile{content: strings.Repeat("#", maxDepotFile+1)}
	f.repos[pilote].files["waf/coraza/before.conf"] = fakeFile{content: "x", mode: "120000"}
	_, cfg := f.start()
	_, _, depots, err := AuditDepots(context.Background(), cfg, apps(pilote))
	if err != nil {
		t.Fatal(err)
	}
	d := depots["app0"]
	all := strings.Join(d.Erreurs, "\n")
	if !strings.Contains(all, "config.conf dépasse") || !strings.Contains(all, "before.conf n'est pas un fichier ordinaire") {
		t.Errorf("erreurs %q", d.Erreurs)
	}
	if len(d.Fichiers["coraza/config.conf"]) > 0 {
		t.Error("fichier trop gros lu")
	}
}

func TestDepotAbsent(t *testing.T) {
	f := newFake(t)
	for k := range f.repos[pilote].files {
		if strings.HasPrefix(k, "waf/") {
			delete(f.repos[pilote].files, k)
		}
	}
	_, cfg := f.start()
	_, _, depots, err := AuditDepots(context.Background(), cfg, apps(pilote))
	if err != nil {
		t.Fatal(err)
	}
	d := depots["app0"]
	if d.PR != nil || len(d.Fichiers) > 0 || len(d.Erreurs) != 1 || d.Erreurs[0] != "waf/ absent de main" {
		t.Errorf("dépôt %+v", d)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/commits") {
			t.Errorf("commits lus sans waf/ : %s", c)
		}
	}
}
