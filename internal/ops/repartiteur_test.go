package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

// Un stage derrière un répartiteur de charge : le DNS de ses hosts vise l'IP du
// répartiteur, ou encore une VM pendant la bascule ; la valeur à poser est
// celle du répartiteur seul. Un stage sans répartiteur garde ses VM.
func TestRepartiteur(t *testing.T) {
	inv := inventory.Inventory{
		VMs: []inventory.VM{
			{Name: "1", Stage: inventory.StageProd, IP: "78.232.54.148"},
			{Name: "2", Stage: inventory.StageProd, IP: "212.47.241.130"},
			{Name: "preprod", Stage: inventory.StagePreprod, IP: ipPP},
		},
		LoadBalancers: map[string]string{inventory.StageProd: "78.232.40.107"},
	}
	ips := ipsDuStage(inv)
	if got := strings.Join(ips[inventory.StageProd], " "); got != "78.232.54.148 212.47.241.130 78.232.40.107" {
		t.Fatalf("IP du stage prod : %s", got)
	}
	if got := strings.Join(ips[inventory.StagePreprod], " "); got != ipPP {
		t.Fatalf("IP du stage preprod : %s", got)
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
	ecarts, _, _ := ControleDNS(context.Background(), res, app, ips[inventory.StageProd])
	if len(ecarts) != 1 || ecarts[0] != "DNS : ailleurs.example.org résout vers 80.247.13.145, hors des IP du stage prod" {
		t.Fatalf("écarts : %v", ecarts)
	}

	v := vuesDNS(app, dnsAPoser(inv, inventory.StageProd), nil, false)
	if len(v) != 3 || v[0].Valeur != "78.232.40.107" {
		t.Fatalf("DNS à poser sur la page de statut : %+v", v)
	}
}
