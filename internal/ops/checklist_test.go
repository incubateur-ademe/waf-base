package ops

import (
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

func etapes(l []Etape) map[string]Etape {
	m := map[string]Etape{}
	for _, e := range l {
		m[e.Nom] = e
	}
	return m
}

func TestChecklistAppEnService(t *testing.T) {
	a := inventory.App{Name: "tacct", Repo: "incubateur-ademe/tacct", Live: true}
	team := map[string]coolify.SharedEnv{
		"UPSTREAM_TACCT": shared(t, "UPSTREAM_TACCT", "https://x.osc-fr1.scalingo.io", false),
		"LOCK_TACCT":     shared(t, "LOCK_TACCT", "x", true),
	}
	v := VueApp{Mode: "block", Lock: "posée", Depot: &VueDepot{Commit: "0123456789abcdef"},
		VMs: []VueVM{{Nom: "1", Ressource: "waf-tacct-1"}}, DNS: []VueDNS{{Host: "tacct.ademe.fr"}}}
	l := checklist(a, v, contexteChecklist{team: team, audite: true, provision: true})
	if len(l) != 8 {
		t.Fatalf("%d étapes : %+v", len(l), l)
	}
	for _, e := range l {
		if e.Statut != etapeOK {
			t.Errorf("%s : %s (%s)", e.Nom, e.Statut, e.Detail)
		}
	}
}

func TestChecklistAppAAjouter(t *testing.T) {
	a := inventory.App{Name: "essai", Repo: "incubateur-ademe/essai"}
	v := VueApp{Mode: "detection", Lock: "non posée", VMs: []VueVM{{Nom: "1", Ressource: "waf-essai-1"}}}
	lignes := []string{"provision : waf-essai-1 à créer, app pas encore en service"}
	m := etapes(checklist(a, v, contexteChecklist{team: map[string]coolify.SharedEnv{}, lignes: lignes, audite: true, provision: true}))
	want := map[string]string{
		"Dossier waf/ dans le dépôt": etapeInconnu,
		"Variable UPSTREAM_ESSAI":    etapeKO,
		"Ressource waf-essai-1":      etapeAttente,
		"Mode block":                 etapeAttente,
		"DNS vers le WAF":            etapeAttente,
		"Certificat":                 etapeAttente,
		"En service (live)":          etapeAttente,
		"Origine fermée":             etapeAttente,
	}
	for nom, s := range want {
		if m[nom].Statut != s {
			t.Errorf("%s : %q, attendu %q (%s)", nom, m[nom].Statut, s, m[nom].Detail)
		}
	}
}

func TestChecklistEcarts(t *testing.T) {
	a := inventory.App{Name: "tacct", Repo: "incubateur-ademe/tacct", Live: true}
	v := VueApp{
		Mode: "illisible (FORCE_DETECTION_TACCT)", Lock: "posée",
		Depot:  &VueDepot{Lint: []string{"after.conf:1 : SecRuleEngine"}},
		VMs:    []VueVM{{Nom: "1", Ressource: "waf-tacct-1"}, {Nom: "10", Ressource: "waf-tacct-10"}},
		DNS:    []VueDNS{{Host: "tacct.ademe.fr", KO: true}},
		Ecarts: []string{"tacct : certificat de tacct.ademe.fr sur 1.2.3.4 : expire le 2027-01-01", "tacct : règles du firewall de tacct : 2 IP en trop"},
	}
	lignes := []string{
		"provision : waf-tacct-1 à aligner sur le plan de la VM 1 (fqdn), provision --apply à relancer",
		"provision : plan de la VM 10 impossible : HTTP 500",
	}
	m := etapes(checklist(a, v, contexteChecklist{team: map[string]coolify.SharedEnv{}, lignes: lignes, audite: true, provision: true}))
	for nom, s := range map[string]string{
		"Dossier waf/ dans le dépôt": etapeKO,
		"Ressource waf-tacct-1":      etapeKO,
		"Ressource waf-tacct-10":     etapeInconnu,
		"Mode block":                 etapeKO,
		"DNS vers le WAF":            etapeKO,
		"Certificat":                 etapeKO,
		"Origine fermée":             etapeKO,
	} {
		if m[nom].Statut != s {
			t.Errorf("%s : %q, attendu %q (%s)", nom, m[nom].Statut, s, m[nom].Detail)
		}
	}
}

// Une plateforme à jeton ajoute l'étape de sa variable ORIGIN_TOKEN_<APP>.
func TestChecklistJetonOrigine(t *testing.T) {
	v := VueApp{Mode: "block", Lock: "non posée", VMs: []VueVM{{Nom: "1", Ressource: "waf-qfdmod-1"}}}
	team := map[string]coolify.SharedEnv{
		"UPSTREAM_QFDMOD": shared(t, "UPSTREAM_QFDMOD", "https://ns-nginx.functions.fnc.fr-par.scw.cloud", false),
	}
	for _, c := range []struct {
		platform string
		jeton    bool
	}{{"scaleway-serverless", true}, {"koyeb", true}, {"scalingo", false}} {
		a := inventory.App{Name: "qfdmod", Repo: "incubateur-ademe/quefairedemesobjets", Platform: c.platform}
		m := etapes(checklist(a, v, contexteChecklist{team: team, audite: true, provision: true}))
		e, ok := m["Variable ORIGIN_TOKEN_QFDMOD"]
		if ok != c.jeton {
			t.Fatalf("%s : étape ORIGIN_TOKEN présente = %v, attendu %v", c.platform, ok, c.jeton)
		}
		if ok && e.Statut != etapeKO {
			t.Errorf("%s : %q, attendu %q (variable absente)", c.platform, e.Statut, etapeKO)
		}
	}
	team["ORIGIN_TOKEN_QFDMOD"] = shared(t, "ORIGIN_TOKEN_QFDMOD", "0b4e8f1c-5a2d-4c3e-9f7a-1d2b3c4d5e6f", true)
	a := inventory.App{Name: "qfdmod", Repo: "incubateur-ademe/quefairedemesobjets", Platform: "scaleway-serverless"}
	if e := etapes(checklist(a, v, contexteChecklist{team: team, audite: true, provision: true}))["Variable ORIGIN_TOKEN_QFDMOD"]; e.Statut != etapeOK {
		t.Errorf("variable posée : %q (%s)", e.Statut, e.Detail)
	}
}

func TestChecklistSansDonnees(t *testing.T) {
	a := inventory.App{Name: "tacct", Live: true}
	v := VueApp{Mode: "inconnu", Lock: "inconnu", VMs: []VueVM{{Nom: "1", Ressource: "waf-tacct-1"}}}
	m := etapes(checklist(a, v, contexteChecklist{}))
	for nom, s := range map[string]string{
		"Dossier waf/ dans le dépôt": etapeKO,
		"Variable UPSTREAM_TACCT":    etapeInconnu,
		"Ressource waf-tacct-1":      etapeInconnu,
		"Mode block":                 etapeInconnu,
		"DNS vers le WAF":            etapeInconnu,
		"Certificat":                 etapeInconnu,
		"Origine fermée":             etapeInconnu,
	} {
		if m[nom].Statut != s {
			t.Errorf("%s : %q, attendu %q (%s)", nom, m[nom].Statut, s, m[nom].Detail)
		}
	}
}
