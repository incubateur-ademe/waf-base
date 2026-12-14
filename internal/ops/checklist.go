package ops

import (
	"fmt"
	"strings"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

const (
	etapeOK      = "ok"
	etapeKO      = "ko"
	etapeAttente = "attente"
	etapeInconnu = "inconnu"
)

type Etape struct {
	Nom, Statut, Detail string
}

func (e Etape) Libelle() string {
	switch e.Statut {
	case etapeOK:
		return "fait"
	case etapeKO:
		return "à corriger"
	case etapeAttente:
		return "à faire"
	}
	return "inconnu"
}

// contexteChecklist : ce que la page sait au-delà de l'app elle-même.
type contexteChecklist struct {
	team      map[string]coolify.SharedEnv
	lignes    []string
	audite    bool
	provision bool
}

// checklist : les étapes de mise en service de MISE-EN-SERVICE, dans l'ordre,
// chacune avec l'état lu par la page. Rien n'y est déclaré à la main.
func checklist(a inventory.App, v VueApp, c contexteChecklist) []Etape {
	var out []Etape
	add := func(nom, statut, detail string) { out = append(out, Etape{nom, statut, detail}) }

	switch d := v.Depot; {
	case a.Repo == "":
		add("Dossier waf/ dans le dépôt", etapeKO, "aucun dépôt dans l'inventaire")
	case d == nil:
		add("Dossier waf/ dans le dépôt", etapeInconnu, "dépôt pas encore lu par l'audit GitHub")
	case len(d.Erreurs) > 0:
		add("Dossier waf/ dans le dépôt", etapeKO, d.Erreurs[0])
	case len(d.Lint) > 0:
		add("Dossier waf/ dans le dépôt", etapeKO, fmt.Sprintf("%d erreur(s) de lint", len(d.Lint)))
	default:
		add("Dossier waf/ dans le dépôt", etapeOK, "lint sans erreur au commit "+court(d.Commit))
	}

	variable := func(nom string) {
		switch s := teamValue(c.team, nom); {
		case c.team == nil:
			add("Variable "+nom, etapeInconnu, "variables d'équipe illisibles")
		case !s.exists:
			add("Variable "+nom, etapeKO, "absente des variables d'équipe SecOps")
		default:
			add("Variable "+nom, etapeOK, "posée")
		}
	}
	variable("UPSTREAM_" + a.EnvSuffix())
	if render.OriginTokenHeader(a.Platform) != "" {
		variable("ORIGIN_TOKEN_" + a.EnvSuffix())
	}

	for _, vm := range v.VMs {
		nom := "Ressource " + vm.Ressource
		switch {
		case !c.provision:
			add(nom, etapeInconnu, "plan de provision non calculé (WAF_OPS_PROVISION absente)")
		case !c.audite:
			add(nom, etapeInconnu, "pas encore audité")
		default:
			statut, detail := etapeOK, "alignée sur l'inventaire au dernier audit"
			for _, l := range c.lignes {
				switch {
				case strings.Contains(l, "provision : "+vm.Ressource+" à créer"):
					statut, detail = etapeAttente, "à créer : wafgen provision --app "+a.Name+" --apply"
					if a.Live {
						statut = etapeKO
					}
				case strings.Contains(l, "provision : "+vm.Ressource+" à aligner"):
					statut, detail = etapeKO, "à aligner : wafgen provision --app "+a.Name+" --apply"
				case strings.Contains(l, "provision : "+vm.Ressource+" : ") && strings.Contains(l, "action(s) ops"):
					statut, detail = etapeKO, "action ops en attente : wafgen provision --app "+a.Name
				case strings.Contains(l, "provision : plan de la VM "+vm.Nom+" impossible"):
					statut, detail = etapeInconnu, "plan de la VM "+vm.Nom+" impossible au dernier audit"
				default:
					continue
				}
				break
			}
			add(nom, statut, detail)
		}
	}

	switch v.Mode {
	case "block":
		add("Mode block", etapeOK, "block")
	case "inconnu", "":
		add("Mode block", etapeInconnu, "variables d'équipe illisibles")
	case "force", "detection":
		detail := v.Mode
		if !v.Echeance.IsZero() {
			detail += " jusqu'au " + v.Echeance.UTC().Format("2006-01-02 15:04 UTC")
		}
		add("Mode block", etapeAttente, detail)
	default:
		add("Mode block", etapeKO, v.Mode)
	}

	dns := func() (string, string) {
		if !a.Live {
			return etapeAttente, "à poser à la bascule, voir « DNS à poser »"
		}
		if !c.audite {
			return etapeInconnu, "pas encore audité"
		}
		n := 0
		for _, r := range v.DNS {
			if r.KO {
				n++
			}
		}
		if n > 0 {
			return etapeKO, fmt.Sprintf("%d host(s) en écart", n)
		}
		return etapeOK, "tous les hosts au dernier audit"
	}
	s, d := dns()
	add("DNS vers le WAF", s, d)

	cert := func() (string, string) {
		if !a.Live {
			return etapeAttente, "obtenu par Traefik une fois le DNS posé"
		}
		if !c.audite {
			return etapeInconnu, "pas encore audité"
		}
		for _, e := range v.Ecarts {
			if strings.Contains(e, "certificat") {
				return etapeKO, e
			}
		}
		return etapeOK, "servi au dernier audit"
	}
	s, d = cert()
	add("Certificat", s, d)

	if a.Live {
		add("En service (live)", etapeOK, "live: true")
	} else {
		add("En service (live)", etapeAttente, "live: false dans l'inventaire")
	}

	switch v.Lock {
	case "posée":
		statut, detail := etapeOK, "LOCK_"+a.EnvSuffix()+" posée"
		for _, e := range v.Ecarts {
			if strings.Contains(e, "règles du firewall") {
				statut, detail = etapeKO, e
				break
			}
		}
		add("Origine fermée", statut, detail)
	case "non posée":
		add("Origine fermée", etapeAttente, "LOCK_"+a.EnvSuffix()+" non posée")
	default:
		add("Origine fermée", etapeInconnu, "variables d'équipe illisibles")
	}
	return out
}

func court(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
