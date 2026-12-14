package provision

import (
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

// Une app Scaleway Serverless reçoit sa clé IAM par ORIGIN_TOKEN_<APP>, comme
// une app Koyeb son jeton.
func TestJetonScalewayServerless(t *testing.T) {
	const y = `
vms:
  "1": { stage: prod, ip: 78.232.54.148 }
defaults:
  ceilings: { events_per_second: 100, upload_max_size: 100MiB, detection_only_max_days: 14 }
  host_header: visitor
  branch: main
  resources: { memory: 512M, cpu_weight: 64 }
  waf_dir: waf
  internal_events: 0
apps:
  qfdmod:
    repo: incubateur-ademe/quefairedemesobjets
    platform: scaleway-serverless
    hosts: [quefairedemesdechets.ademe.fr]
    host_header: upstream
`
	apps, err := inventory.Parse([]byte(y), map[string]bool{"scaleway-serverless": true})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]envWant{}
	for _, e := range wantEnvs(apps[0], testConfig("x")) {
		keys[e.key] = e
	}
	tok, ok := keys["ORIGIN_TOKEN"]
	if !ok || tok.value != "{{team.ORIGIN_TOKEN_QFDMOD}}" || !tok.required {
		t.Fatalf("ORIGIN_TOKEN = %+v (posé : %v)", tok, ok)
	}
	if keys["WAF_PLATFORM"].value != "scaleway-serverless" || keys["WAF_HOST_HEADER"].value != "upstream" {
		t.Fatalf("plateforme et host_header = %q, %q", keys["WAF_PLATFORM"].value, keys["WAF_HOST_HEADER"].value)
	}
	if showEnv("ORIGIN_TOKEN", "0b4e8f1c-5a2d-4c3e-9f7a-1d2b3c4d5e6f") != "(valeur masquée)" {
		t.Fatal("clé IAM littérale affichée dans le plan")
	}
}
