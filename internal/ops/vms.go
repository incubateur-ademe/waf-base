package ops

import (
	"context"
	"strings"

	"github.com/incubateur-ademe/waf-base/internal/coolify"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
)

type LigneVM struct {
	Nom, Stage, IP, Base, Repartiteur string
	Ressources                        int
	Ecarts                            []string
}

// lignesVM : une ligne par VM des stages suivis. La base est choisie comme
// le fait ControlePlan, puis sa référence {{team.X}} ou {{server.X}} est
// résolue par resoudre. Les écarts sont ceux de provision qui nomment la VM
// ou l'une de ses ressources.
func lignesVM(inv inventory.Inventory, stages map[string]bool, p *Provision, ecarts []string, resoudre func(ref, server string) string) []LigneVM {
	var out []LigneVM
	for _, vm := range inv.VMs {
		if !stages[vm.Stage] {
			continue
		}
		l := LigneVM{Nom: vm.Name, Stage: vm.Stage, IP: vm.IP, Repartiteur: "aucun"}
		if ip, ok := inv.LoadBalancer(vm.Stage); ok {
			l.Repartiteur = ip
		}
		switch pv, ok := provisionVM(p, vm.Name); {
		case p == nil:
			l.Base = "inconnue (WAF_OPS_PROVISION absente)"
		case !ok:
			l.Base = "absente de WAF_OPS_PROVISION"
		case pv.BaseRef != "":
			l.Base = pv.BaseRef
		case p.BaseRef != "":
			l.Base = p.BaseRef
		default:
			l.Base = provision.DefaultBaseRef
		}
		if pv, ok := provisionVM(p, vm.Name); ok && resoudre != nil {
			l.Base = resoudre(l.Base, pv.Server)
		}
		var res []string
		for _, a := range inv.Apps {
			if a.Stage == vm.Stage {
				res = append(res, provision.ResourceName(a, vm.Name))
			}
		}
		l.Ressources = len(res)
		for _, e := range ecarts {
			if !strings.Contains(e, "provision : ") {
				continue
			}
			if strings.Contains(e, "VM "+vm.Name+" ") || strings.Contains(e, "VM "+vm.Name+",") || strings.HasSuffix(e, "VM "+vm.Name) {
				l.Ecarts = append(l.Ecarts, e)
				continue
			}
			for _, r := range res {
				if strings.Contains(e, "provision : "+r+" ") {
					l.Ecarts = append(l.Ecarts, e)
					break
				}
			}
		}
		out = append(out, l)
	}
	return out
}

// resolveurBase lit {{team.WAF_BASE}} dans les variables d'équipe et
// {{server.WAF_BASE}} dans celles du serveur Coolify de la VM, une fois par
// serveur. Toute autre clé reste une référence : WAF_OPS_PROVISION pourrait
// en citer une secrète, que la page ne doit pas rendre.
func resolveurBase(ctx context.Context, api provision.API, team map[string]coolify.SharedEnv) func(ref, server string) string {
	serveurs := map[string]map[string]coolify.SharedEnv{}
	return func(ref, server string) string {
		r := strings.TrimSpace(ref)
		if !strings.HasPrefix(r, "{{") || !strings.HasSuffix(r, "}}") {
			return ref
		}
		portee, cle, ok := strings.Cut(strings.TrimSpace(r[2:len(r)-2]), ".")
		if !ok || cle != "WAF_BASE" {
			return ref
		}
		var m map[string]coolify.SharedEnv
		switch portee {
		case "team":
			m = team
		case "server":
			if api == nil || server == "" {
				return ref + " (serveur non lu)"
			}
			if _, lu := serveurs[server]; !lu {
				l, err := api.ListServerEnvs(ctx, server)
				if err != nil {
					serveurs[server] = nil
				} else {
					serveurs[server] = map[string]coolify.SharedEnv{}
					for _, e := range l {
						serveurs[server][e.Key] = e
					}
				}
			}
			m = serveurs[server]
		default:
			return ref
		}
		if m == nil {
			return ref + " (illisible)"
		}
		switch v := teamValue(m, cle); {
		case !v.exists:
			return ref + " (absente)"
		case !v.readable:
			return ref + " (illisible)"
		default:
			return v.value + " (" + ref + ")"
		}
	}
}

func provisionVM(p *Provision, nom string) (ProvisionVM, bool) {
	if p == nil {
		return ProvisionVM{}, false
	}
	pv, ok := p.VMs[nom]
	return pv, ok
}
