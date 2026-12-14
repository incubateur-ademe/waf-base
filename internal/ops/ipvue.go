package ops

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

const ipVueTimeout = 15 * time.Second

// IP de TEST-NET-3 (RFC 5737), posée dans les en-têtes de proxy : un WAF qui
// la rend croit l'en-tête plutôt que la connexion.
var ipForgee = netip.MustParseAddr("203.0.113.77")

// VueIP rend la réponse de /__waf/ip d'une VM pour un host.
type VueIP interface {
	IPVue(ctx context.Context, ip, host string) (status int, corps string, err error)
}

// IPServie joint ip:443 avec le host en SNI, comme TLSServi, et demande
// /__waf/ip avec des en-têtes de proxy forgés. Roots et Dial ne servent
// qu'aux tests.
type IPServie struct {
	Roots *x509.CertPool
	Dial  func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (s IPServie) IPVue(ctx context.Context, ip, host string) (int, string, error) {
	d := s.Dial
	if d == nil {
		d = (&net.Dialer{Timeout: ipVueTimeout}).DialContext
	}
	c := &http.Client{
		Timeout: ipVueTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d(ctx, network, net.JoinHostPort(ip, "443"))
			},
			TLSClientConfig:     &tls.Config{ServerName: host, RootCAs: s.Roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: ipVueTimeout,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/__waf/ip", nil)
	if err != nil {
		return 0, "", err
	}
	f := ipForgee.String()
	req.Header.Set("User-Agent", "waf-ops-sonde")
	req.Header.Set("X-Forwarded-For", f)
	req.Header.Set("X-Real-IP", f)
	req.Header.Set("CF-Connecting-IP", f)
	req.Header.Set("True-Client-IP", f)
	req.Header.Set("Forwarded", "for="+f)
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return resp.StatusCode, strings.TrimSpace(string(body)), nil
}

// ControleIPVue : sur chaque cible du stage de l'app (ciblesDuStage),
// /__waf/ip du premier host rend une IP qui n'est pas celle des en-têtes
// forgés. Appelé par une IP publique, il rend une IP publique, celle d'outils ;
// appelé par une IP privée, par le Private Network, une IPv4 privée, celle
// d'outils sur ce réseau. vues rassemble les IP rendues, pour comparer les VM
// et les apps entre elles.
//
// Une VM injoignable ou un certificat refusé ne fait qu'une note :
// ControleCertificats porte déjà l'écart.
func ControleIPVue(ctx context.Context, v VueIP, a inventory.App, vmIPs []string) (ecarts, notes []string, incertains int, vues []netip.Addr) {
	if len(a.Hosts) == 0 {
		return nil, nil, 0, nil
	}
	h := a.Hosts[0]
	for _, ip := range vmIPs {
		quoi := fmt.Sprintf("/__waf/ip de %s sur %s", h, ip)
		status, corps, err := v.IPVue(ctx, ip, h)
		if err != nil {
			msg, reseau := tlsProbleme(err)
			notes = append(notes, quoi+" : "+msg+" ("+propre(err.Error(), 300)+")")
			if reseau {
				incertains++
			}
			continue
		}
		if status != http.StatusOK {
			ecarts = append(ecarts, fmt.Sprintf("%s : HTTP %d au lieu de 200", quoi, status))
			continue
		}
		cible, _ := netip.ParseAddr(ip)
		privee := cible.IsPrivate()
		addr, perr := netip.ParseAddr(corps)
		addr = addr.Unmap()
		switch {
		case perr != nil:
			ecarts = append(ecarts, quoi+" : la réponse n'est pas une IP")
		case addr == ipForgee:
			ecarts = append(ecarts, quoi+" : rend l'IP forgée par en-tête, le WAF croit X-Forwarded-For, X-Real-IP, CF-Connecting-IP ou Forwarded")
		case privee && (!addr.Is4() || !addr.IsPrivate()):
			ecarts = append(ecarts, fmt.Sprintf("%s : rend %s, IPv4 privée d'outils attendue par le Private Network", quoi, addr))
		case !privee && (!addr.IsGlobalUnicast() || addr.IsPrivate()):
			ecarts = append(ecarts, fmt.Sprintf("%s : rend %s, une IP non publique (proxy interne pris pour l'appelant)", quoi, addr))
		default:
			vues = append(vues, addr)
		}
	}
	return ecarts, notes, incertains, vues
}

// ipVuesUniques : toutes les sondes partent d'outils, une seule IP est
// attendue sur l'ensemble des VM et des apps.
func ipVuesUniques(vues []netip.Addr) []string {
	set := map[netip.Addr]bool{}
	for _, a := range vues {
		set[a] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a.String())
	}
	sort.Strings(out)
	return out
}
