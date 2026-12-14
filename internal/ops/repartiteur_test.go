package ops

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

// Un stage derrière un répartiteur de charge : 80 et 443 de ses VM sont fermés
// au public. Le DNS de ses hosts ne vise que le répartiteur, et l'audit joint
// chaque VM par son IP privée, puis le répartiteur par son IP publique. Un
// stage sans répartiteur garde ses VM, par leur IP publique.
func TestRepartiteur(t *testing.T) {
	inv := inventory.Inventory{
		VMs: []inventory.VM{
			{Name: "1", Stage: inventory.StageProd, IP: "78.232.54.148", PrivateIP: "172.16.12.5"},
			{Name: "2", Stage: inventory.StageProd, IP: "212.47.241.130", PrivateIP: "172.16.12.8"},
			{Name: "preprod", Stage: inventory.StagePreprod, IP: ipPP},
		},
		LoadBalancers: map[string]string{inventory.StageProd: "78.232.40.107"},
	}
	cibles := ciblesDuStage(inv)
	if got := strings.Join(cibles[inventory.StageProd], " "); got != "172.16.12.5 172.16.12.8 78.232.40.107" {
		t.Fatalf("cibles du stage prod : %s", got)
	}
	if got := strings.Join(cibles[inventory.StagePreprod], " "); got != ipPP {
		t.Fatalf("cibles du stage preprod : %s", got)
	}
	if got := strings.Join(dnsAPoser(inv, inventory.StageProd), " "); got != "78.232.40.107" {
		t.Fatalf("DNS à poser en prod : %s", got)
	}
	if got := strings.Join(dnsAPoser(inv, inventory.StagePreprod), " "); got != ipPP {
		t.Fatalf("DNS à poser en preprod : %s", got)
	}

	app := inventory.App{Name: "a", Stage: inventory.StageProd, Hosts: []string{"bascule.example.org", "avant.example.org", "ailleurs.example.org"}}
	res := fakeResolver{
		"bascule.example.org":  {"78.232.40.107"},
		"avant.example.org":    {"78.232.54.148"},
		"ailleurs.example.org": {"80.247.13.145"},
	}
	ecarts, _, _ := ControleDNS(context.Background(), res, app, dnsAPoser(inv, inventory.StageProd))
	want := []string{
		"DNS : avant.example.org résout vers 78.232.54.148, hors des IP du stage prod",
		"DNS : ailleurs.example.org résout vers 80.247.13.145, hors des IP du stage prod",
	}
	if strings.Join(ecarts, "\n") != strings.Join(want, "\n") {
		t.Fatalf("écarts : %v", ecarts)
	}
	pp := inventory.App{Name: "p", Stage: inventory.StagePreprod, Hosts: []string{"pp.example.org"}}
	if ecarts, _, _ := ControleDNS(context.Background(), fakeResolver{"pp.example.org": {ipPP}}, pp, dnsAPoser(inv, inventory.StagePreprod)); len(ecarts) != 0 {
		t.Fatalf("stage sans répartiteur : %v", ecarts)
	}

	v := vuesDNS(app, dnsAPoser(inv, inventory.StageProd), nil, false)
	if len(v) != 3 || v[0].Valeur != "78.232.40.107" {
		t.Fatalf("DNS à poser sur la page de statut : %+v", v)
	}
}

// Par le Private Network, /__waf/ip rend l'IP privée d'outils : une IP
// publique ou l'IP forgée y sont des écarts, comme une IP privée par le
// répartiteur.
func TestControleIPVuePrivee(t *testing.T) {
	a := inventory.App{Name: "a", Hosts: []string{"a.example.org"}}
	f := &fakeIPVue{rep: map[string]func() (int, string, error){
		"172.16.12.5":   func() (int, string, error) { return 200, "172.16.12.2", nil },
		"172.16.12.8":   func() (int, string, error) { return 200, "51.15.216.229", nil },
		"172.16.12.9":   func() (int, string, error) { return 200, "203.0.113.77", nil },
		"172.16.12.11":  func() (int, string, error) { return 200, "fd00::2", nil },
		"78.232.40.107": func() (int, string, error) { return 200, "51.15.216.229", nil },
	}}
	ecarts, notes, inc, vues := ControleIPVue(context.Background(), f, a,
		[]string{"172.16.12.5", "172.16.12.8", "172.16.12.9", "172.16.12.11", "78.232.40.107"})
	want := []string{
		"/__waf/ip de a.example.org sur 172.16.12.8 : rend 51.15.216.229, IPv4 privée d'outils attendue par le Private Network",
		"/__waf/ip de a.example.org sur 172.16.12.9 : rend l'IP forgée par en-tête",
		"/__waf/ip de a.example.org sur 172.16.12.11 : rend fd00::2, IPv4 privée d'outils attendue par le Private Network",
	}
	if len(ecarts) != len(want) || notes != nil || inc != 0 {
		t.Fatalf("écarts : %v, notes : %v, incertains : %d", ecarts, notes, inc)
	}
	for i, w := range want {
		if !strings.HasPrefix(ecarts[i], w) {
			t.Fatalf("écart %d : %q, attendu %q", i, ecarts[i], w)
		}
	}
	if len(vues) != 2 || vues[0] != netip.MustParseAddr("172.16.12.2") || vues[1] != netip.MustParseAddr("51.15.216.229") {
		t.Fatalf("IP vues : %v", vues)
	}

	e, n := bilanIPVues(vues)
	if len(e) != 0 || strings.Join(n, "\n") != "IP d'outils vue par /__waf/ip : 51.15.216.229\nIP privée d'outils vue par /__waf/ip sur le Private Network : 172.16.12.2" {
		t.Fatalf("bilan : %v %v", e, n)
	}
	e, _ = bilanIPVues(append(vues, netip.MustParseAddr("10.0.1.1")))
	if strings.Join(e, "\n") != "/__waf/ip rend des IP privées différentes selon la VM ou l'app : 10.0.1.1, 172.16.12.2" {
		t.Fatalf("IP privées différentes : %v", e)
	}
}
