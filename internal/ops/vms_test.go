package ops

import (
	"context"
	"errors"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
)

func TestLignesVM(t *testing.T) {
	inv := inventory.Inventory{
		VMs: []inventory.VM{
			{Name: "1", Stage: "prod", IP: "1.1.1.1"},
			{Name: "10", Stage: "prod", IP: "1.1.1.10"},
			{Name: "preprod", Stage: "preprod", IP: "2.2.2.2"},
			{Name: "x", Stage: "autre", IP: "3.3.3.3"},
		},
		Apps: []inventory.App{
			{Name: "tacct", Stage: "prod"},
			{Name: "ngc", Stage: "prod"},
			{Name: "pilote", Stage: "preprod"},
		},
		LoadBalancers: map[string]string{"prod": "9.9.9.9"},
	}
	p := &Provision{BaseRef: "v2.3.0", VMs: map[string]ProvisionVM{"1": {BaseRef: "abc123"}, "10": {}}}
	ecarts := []string{
		"provision : waf-tacct-1 à aligner sur le plan de la VM 1 (fqdn), provision --apply à relancer",
		"provision : waf-tacct-10 à créer alors que l'app est en service",
		"provision : VM preprod absente de WAF_OPS_PROVISION",
		"tacct : certificat de tacct.ademe.fr sur 1.1.1.1 : expire le 2027-01-01",
	}
	l := lignesVM(inv, map[string]bool{"prod": true, "preprod": true}, p, ecarts, nil)
	if len(l) != 3 {
		t.Fatalf("%d lignes : %+v", len(l), l)
	}
	if l[0].Base != "abc123" || l[0].Repartiteur != "9.9.9.9" || l[0].Ressources != 2 || len(l[0].Ecarts) != 1 {
		t.Errorf("VM 1 : %+v", l[0])
	}
	if l[1].Base != "v2.3.0" || len(l[1].Ecarts) != 1 || l[1].Ecarts[0] != ecarts[1] {
		t.Errorf("VM 10 : %+v", l[1])
	}
	if l[2].Base != "absente de WAF_OPS_PROVISION" || l[2].Repartiteur != "aucun" || l[2].Ressources != 1 || len(l[2].Ecarts) != 1 {
		t.Errorf("VM preprod : %+v", l[2])
	}

	l = lignesVM(inv, map[string]bool{"prod": true}, &Provision{VMs: map[string]ProvisionVM{"1": {}}}, nil, nil)
	if l[0].Base != provision.DefaultBaseRef {
		t.Errorf("base par défaut : %+v", l[0])
	}
	l = lignesVM(inv, map[string]bool{"prod": true}, nil, nil, nil)
	if l[0].Base != "inconnue (WAF_OPS_PROVISION absente)" {
		t.Errorf("sans provision : %+v", l[0])
	}
}

type fakeServeurs struct {
	provision.API
	envs   map[string][]coolify.SharedEnv
	appels int
}

func (f *fakeServeurs) ListServerEnvs(_ context.Context, uuid string) ([]coolify.SharedEnv, error) {
	f.appels++
	l, ok := f.envs[uuid]
	if !ok {
		return nil, errors.New("HTTP 404")
	}
	return l, nil
}

func TestResolveurBase(t *testing.T) {
	api := &fakeServeurs{envs: map[string][]coolify.SharedEnv{
		"srv1": {shared(t, "WAF_BASE", "ghcr.io/incubateur-ademe/waf-base:2.3.0", false)},
		"srv2": {shared(t, "WAF_BASE", "", true)},
	}}
	team := map[string]coolify.SharedEnv{
		"WAF_BASE":         shared(t, "WAF_BASE", "ghcr.io/incubateur-ademe/waf-base:2.2.0", false),
		"CLOUDFLARE_TOKEN": shared(t, "CLOUDFLARE_TOKEN", "secret", false),
	}
	r := resolveurBase(context.Background(), api, team)
	for _, c := range []struct{ ref, srv, want string }{
		{"{{server.WAF_BASE}}", "srv1", "ghcr.io/incubateur-ademe/waf-base:2.3.0 ({{server.WAF_BASE}})"},
		{"{{server.WAF_BASE}}", "srv1", "ghcr.io/incubateur-ademe/waf-base:2.3.0 ({{server.WAF_BASE}})"},
		{"{{server.WAF_BASE}}", "srv2", "{{server.WAF_BASE}} (illisible)"},
		{"{{server.WAF_BASE}}", "srv3", "{{server.WAF_BASE}} (illisible)"},
		{"{{server.AUTRE}}", "srv1", "{{server.AUTRE}}"},
		{"{{team.CLOUDFLARE_TOKEN}}", "", "{{team.CLOUDFLARE_TOKEN}}"},
		{"{{team.WAF_BASE}}", "", "ghcr.io/incubateur-ademe/waf-base:2.2.0 ({{team.WAF_BASE}})"},
		{"abc123", "srv1", "abc123"},
	} {
		if got := r(c.ref, c.srv); got != c.want {
			t.Errorf("%s sur %s : %q, attendu %q", c.ref, c.srv, got, c.want)
		}
	}
	if api.appels != 3 {
		t.Errorf("%d lectures de serveur, attendu une par serveur", api.appels)
	}
	if got := resolveurBase(context.Background(), nil, nil)("{{server.WAF_BASE}}", "srv1"); got != "{{server.WAF_BASE}} (serveur non lu)" {
		t.Errorf("sans client : %q", got)
	}
}
