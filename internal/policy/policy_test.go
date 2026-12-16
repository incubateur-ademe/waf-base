package policy

import "testing"

// Les motifs de policy/origines.yaml sont le seul rempart contre une origine
// libre (SSRF vers le Private Network ou Coolify) : chaque plateforme a ses cas
// admis et ses contournements refusés.
func TestOriginesDuRepo(t *testing.T) {
	p, err := Load("../../policy")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		platform, upstream string
		admise             bool
	}{
		{"scalingo", "https://quefairedemesobjets.osc-fr1.scalingo.io", true},
		{"scalingo", "https://tacct-prod.osc-secnum-fr1.scalingo.io", true},
		{"scalingo", "https://x.osc-fr1.scalingo.io.evil.example", false},
		{"koyeb", "https://tet.koyeb.app", true},
		{"scaleway-serverless", "https://lvaoprodgateway-nginx.functions.fnc.fr-par.scw.cloud", true},
		{"scaleway-serverless", "http://lvaoprodgateway-nginx.functions.fnc.fr-par.scw.cloud", false},
		{"scaleway-serverless", "https://lvaoprodgateway-nginx.functions.fnc.nl-ams.scw.cloud", false},
		{"scaleway-serverless", "https://a.b.functions.fnc.fr-par.scw.cloud", false},
		{"scaleway-serverless", "https://-x.functions.fnc.fr-par.scw.cloud", false},
		{"scaleway-serverless", "https://X.functions.fnc.fr-par.scw.cloud", false},
		{"scaleway-serverless", "https://x.functions.fnc.fr-par.scw.cloud.evil.example", false},
		{"scaleway-serverless", "https://x.functions.fnc.fr-par.scw.cloud/chemin", false},
		{"scaleway-serverless", "https://x.functions.fnc.fr-par.scw.cloud:8443", false},
		{"scaleway-serverless", "https://x.functions-fnc.fr-par.scw.cloud", false},
		// Endpoint privé d'un Private Network : écarté par l'ADR 0002.
		{"scaleway-serverless", "https://abc.def.internal", false},
		{"scaleway-serverless", "https://quefairedemesobjets.osc-fr1.scalingo.io", false},
		{"coolify", "https://x.example.org", false},
		{"vm", "https://origine.territoiresentransitions.fr", true},
		{"vm", "https://origine.preprod.territoiresentransitions.fr", true},
		// Host public : il résout vers le WAF, qui s'appellerait lui-même.
		{"vm", "https://app.territoiresentransitions.fr", false},
		{"vm", "https://origine.app.preprod.territoiresentransitions.fr", false},
		{"vm", "https://origine-territoiresentransitions.fr", false},
		{"vm", "https://origine.territoiresentransitions.fr.evil.example", false},
		{"vm", "https://origine.territoiresentransitions.fr:8443", false},
		{"vm", "https://origine.territoiresentransitions.fr/chemin", false},
		{"vm", "http://origine.territoiresentransitions.fr", false},
		{"vm", "https://78.232.33.4", false},
		{"vm", "https://10.0.0.1", false},
		{"koyeb", "https://origine.territoiresentransitions.fr", false},
		{"inconnue", "https://x.osc-fr1.scalingo.io", false},
	}
	for _, c := range cases {
		if got := p.OrigineAdmise(c.platform, c.upstream); got != c.admise {
			t.Errorf("%s %s : admise = %v, attendu %v", c.platform, c.upstream, got, c.admise)
		}
	}
}
