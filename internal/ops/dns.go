package ops

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

// Plages publiées par Cloudflare (www.cloudflare.com/ips-v4 et ips-v6,
// relevées le 2026-11-20). Une liste périmée donne un écart sur une app edge,
// jamais un faux OK.
var cloudflareRanges = prefixes(
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

func prefixes(l ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(l))
	for _, s := range l {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

const (
	dnsTimeout = 10 * time.Second
	// Adresses citées au plus par host : le reste vient du DNS de la startup
	// et remplirait le pulse.
	maxIPsCitees = 3
)

// ControleDNS : chaque host de l'app résout vers les IP des VM de son stage.
// Une app en edge: cloudflare avec edge_zones est contrôlée host par host : un
// host d'une de ses zones résout vers Cloudflare seul, qui pose la règle
// waf-edge-<app>, et un host hors zone vers les VM seules, puisque la règle ne
// le vise pas. Sans edge_zones, chaque host peut résoudre vers l'un ou
// l'autre. Toute autre adresse, IPv6 comprise, envoie des visiteurs hors du
// WAF. incertains compte les résolutions restées sans réponse.
func ControleDNS(ctx context.Context, res Resolver, a inventory.App, vmIPs []string) (ecarts, notes []string, incertains int) {
	vms := map[netip.Addr]bool{}
	for _, s := range vmIPs {
		if ip, err := netip.ParseAddr(s); err == nil {
			vms[ip] = true
		}
	}
	edge := a.Edge == render.EdgeCloudflare
	zoneDe := map[string]string{}
	if edge {
		for z, hs := range a.ZoneHosts() {
			for _, h := range hs {
				zoneDe[h] = z
			}
		}
	}
	parZone := edge && len(a.EdgeZones) > 0
	for _, h := range a.Hosts {
		zone := zoneDe[h]
		okVM := !parZone || zone == ""
		okCF := edge && (!parZone || zone != "")
		lctx, cancel := context.WithTimeout(ctx, dnsTimeout)
		addrs, err := res.LookupIPAddr(lctx, h)
		cancel()
		if err != nil {
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				ecarts = append(ecarts, fmt.Sprintf("DNS : %s ne résout pas", h))
			} else {
				ecarts = append(ecarts, fmt.Sprintf("DNS : résolution de %s en échec", h))
				notes = append(notes, fmt.Sprintf("DNS : %s : %v", h, err))
				incertains++
			}
			continue
		}
		var hors []string
		v4 := false
		for _, ad := range addrs {
			ip, ok := netip.AddrFromSlice(ad.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is4() {
				v4 = true
			}
			if (okVM && vms[ip]) || (okCF && inRanges(ip, cloudflareRanges)) {
				continue
			}
			hors = append(hors, ip.String())
		}
		sort.Strings(hors)
		switch {
		case len(hors) > 0:
			var attendu string
			switch {
			case okVM && okCF:
				attendu = "les IP des VM du stage " + a.Stage + " ou Cloudflare"
			case okCF:
				attendu = "Cloudflare (zone " + zone + ")"
			default:
				attendu = "les IP des VM du stage " + a.Stage
				if parZone {
					attendu += " (host hors des edge_zones)"
				}
			}
			cite := hors
			if len(cite) > maxIPsCitees {
				cite = append(append([]string{}, hors[:maxIPsCitees]...), fmt.Sprintf("et %d autre(s)", len(hors)-maxIPsCitees))
			}
			ecarts = append(ecarts, fmt.Sprintf("DNS : %s résout vers %s, hors de %s", h, strings.Join(cite, " "), attendu))
		case !v4:
			ecarts = append(ecarts, fmt.Sprintf("DNS : %s sans adresse IPv4", h))
		}
	}
	return ecarts, notes, incertains
}

func inRanges(ip netip.Addr, ranges []netip.Prefix) bool {
	for _, p := range ranges {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
