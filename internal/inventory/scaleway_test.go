package inventory

import (
	"strings"
	"testing"
)

// Scaleway Serverless route d'après le Host : une entrée qui hérite du
// host_header: visitor des défauts est refusée.
func TestScalewayServerlessHostHeader(t *testing.T) {
	entree := func(hh string) string {
		y := base + `
  qfdmod:
    repo: incubateur-ademe/quefairedemesobjets
    platform: scaleway-serverless
    hosts: [quefairedemesdechets.ademe.fr]
`
		if hh != "" {
			y += "    host_header: " + hh + "\n"
		}
		return y
	}
	for _, hh := range []string{"", "visitor"} {
		_, err := Parse([]byte(entree(hh)), platforms(t))
		if err == nil || !strings.Contains(err.Error(), "upstream attendu pour la plateforme scaleway-serverless") {
			t.Errorf("host_header %q : erreur = %v", hh, err)
		}
	}
	apps, err := Parse([]byte(entree("upstream")), platforms(t))
	if err != nil {
		t.Fatal(err)
	}
	if apps[0].Platform != "scaleway-serverless" || apps[0].HostHeader != "upstream" {
		t.Fatalf("app = %+v", apps[0])
	}
}
