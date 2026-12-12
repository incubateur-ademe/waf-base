package ops

import (
	"net/url"
	"sort"
	"strings"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

const (
	tacheAudit   = "audit"
	vmuiURL      = "https://log.waf.ops.incubateur.ademe.dev/select/vmui/"
	grafanaURL   = "https://grafana.incubateur.ademe.fr/d/waf/waf"
	requeteRefus = "kind:audit | fields _time, transaction.client_ip, transaction.request.method, transaction.server_id, transaction.request.uri | sort by (_time desc)"
)

type VueDNS struct {
	Host, Type, Valeur, Cloudflare, Etat string
	KO                                   bool
}

// vueVM : une VM de l'app, sa ressource Coolify et les liens vers ses logs et
// ses graphs. Le label vm de waf-metrics vaut waf-<nom de la VM>.
func vueVM(a inventory.App, vm inventory.VM) VueVM {
	res := provision.ResourceName(a, vm.Name)
	return VueVM{
		Nom: vm.Name, IP: vm.IP, Servi: attendObs, Ressource: res,
		Logs:   lienVmui(`app:"`+res+`"`, "last_1_hour"),
		Refus:  lienVmui(`app:"`+res+`" `+requeteRefus, "last_24_hours"),
		Graphs: grafanaURL + "?" + url.Values{"var-vm": {"waf-" + vm.Name}, "var-app": {res}}.Encode(),
	}
}

func lienVmui(q, periode string) string {
	return vmuiURL + "#/?query=" + strings.ReplaceAll(url.QueryEscape(q), "+", "%20") + "&g0.relative_time=" + periode
}

// vuesDNS : l'enregistrement à poser pour chaque host, et son état lu dans les
// écarts de l'audit. L'audit ne contrôle que les apps live : avant, l'état dit
// seulement quoi poser.
func vuesDNS(a inventory.App, ips []string, ecarts []string, audite bool) []VueDNS {
	sort.Strings(ips)
	valeur := strings.Join(ips, ", ")
	zoneDe := map[string]string{}
	for z, hs := range a.ZoneHosts() {
		for _, h := range hs {
			zoneDe[h] = z
		}
	}
	edge := a.Edge == render.EdgeCloudflare
	var out []VueDNS
	for _, h := range a.Hosts {
		v := VueDNS{Host: h, Type: "A", Valeur: valeur, Cloudflare: "non"}
		switch {
		case edge && len(a.EdgeZones) == 0:
			v.Cloudflare = "proxy au choix"
		case edge && zoneDe[h] != "":
			v.Cloudflare = "proxy activé (zone " + zoneDe[h] + ")"
		}
		switch {
		case !a.Live:
			v.Etat = "contrôlé une fois l'app live"
		case !audite:
			v.Etat = "pas encore audité"
		default:
			v.Etat = "ok au dernier audit"
			for _, e := range ecarts {
				if strings.Contains(e, "DNS : ") && (strings.Contains(e, " "+h+" ") || strings.HasSuffix(e, " "+h)) {
					v.Etat, v.KO = e, true
					break
				}
			}
		}
		out = append(out, v)
	}
	return out
}
