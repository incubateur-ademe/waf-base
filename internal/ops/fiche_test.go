package ops

import (
	"net/url"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

func TestVueVMLiens(t *testing.T) {
	v := vueVM(inventory.App{Name: "tacct"}, inventory.VM{Name: "1", IP: "78.232.54.148"})
	if v.Ressource != "waf-tacct-1" {
		t.Fatalf("ressource %q", v.Ressource)
	}
	g, err := url.Parse(v.Graphs)
	if err != nil || g.Query().Get("var-vm") != "waf-1" || g.Query().Get("var-app") != "waf-tacct-1" {
		t.Fatalf("graphs %q", v.Graphs)
	}
	for _, l := range []string{v.Logs, v.Refus} {
		frag := strings.TrimPrefix(l, vmuiURL+"#/?")
		q, err := url.ParseQuery(frag)
		if err != nil || !strings.HasPrefix(q.Get("query"), `app:"waf-tacct-1"`) {
			t.Fatalf("lien vmui %q", l)
		}
	}
	if !strings.Contains(v.Refus, url.QueryEscape("kind:audit")) {
		t.Fatalf("refus sans kind:audit : %q", v.Refus)
	}
}

func TestVuesDNS(t *testing.T) {
	a := inventory.App{
		Name: "tacct", Live: true, Edge: "cloudflare", EdgeZones: []string{"tacct.ademe.fr"},
		Hosts: []string{"tacct.ademe.fr", "www.tacct.ademe.fr", "facili-tacct.beta.gouv.fr"},
	}
	ecarts := []string{
		"audit : tacct : DNS : facili-tacct.beta.gouv.fr résout vers 1.2.3.4, hors de les IP des VM du stage prod (host hors des edge_zones)",
		"audit : tacct : certificat de www.tacct.ademe.fr expiré",
	}
	v := vuesDNS(a, []string{"78.232.54.148"}, ecarts, true)
	if len(v) != 3 {
		t.Fatalf("%+v", v)
	}
	if v[0].Cloudflare != "proxy activé (zone tacct.ademe.fr)" || v[0].KO || v[0].Etat != "ok au dernier audit" || v[0].Valeur != "78.232.54.148" {
		t.Errorf("host de zone : %+v", v[0])
	}
	if v[1].KO {
		t.Errorf("écart de certificat pris pour un écart DNS : %+v", v[1])
	}
	if v[2].Cloudflare != "non" || !v[2].KO {
		t.Errorf("host hors zone : %+v", v[2])
	}

	a.Live = false
	if v := vuesDNS(a, nil, ecarts, true); v[2].KO || v[2].Etat != "contrôlé une fois l'app live" {
		t.Errorf("app pas live : %+v", v[2])
	}
	a.Live, a.EdgeZones = true, nil
	if v := vuesDNS(a, nil, nil, false); v[0].Cloudflare != "proxy au choix" || v[0].Etat != "pas encore audité" {
		t.Errorf("edge sans zones, jamais audité : %+v", v[0])
	}
}
