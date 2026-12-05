package ops

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
)

func TestIPServie(t *testing.T) {
	p := newPKI(t)
	var sni string
	var req *http.Request
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req = r
		fmt.Fprint(w, "51.15.216.229\n")
	}))
	cert := p.leafNoms(t, time.Now().Add(60*24*time.Hour), "waf-pilote.incubateur.ademe.dev")
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sni = hi.ServerName
		return &cert, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	var dials []string
	s := IPServie{Roots: p.roots, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials = append(dials, addr)
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	status, corps, err := s.IPVue(context.Background(), ipPP, "waf-pilote.incubateur.ademe.dev")
	if err != nil || status != 200 || corps != "51.15.216.229" {
		t.Fatalf("%d %q %v", status, corps, err)
	}
	if len(dials) != 1 || dials[0] != ipPP+":443" || sni != "waf-pilote.incubateur.ademe.dev" ||
		req.Host != "waf-pilote.incubateur.ademe.dev" || req.URL.Path != "/__waf/ip" {
		t.Fatalf("appel : %v %s %s %s", dials, sni, req.Host, req.URL.Path)
	}
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
		if req.Header.Get(h) != "203.0.113.77" {
			t.Fatalf("%s non forgé : %q", h, req.Header.Get(h))
		}
	}
	if req.Header.Get("X-Ademe-Edge") != "" || req.Header.Get("Forwarded") != "for=203.0.113.77" {
		t.Fatalf("en-têtes : %v", req.Header)
	}

	s.Roots = newPKI(t).roots
	if _, _, err := s.IPVue(context.Background(), ipPP, "waf-pilote.incubateur.ademe.dev"); err == nil {
		t.Fatal("certificat d'une autorité inconnue accepté")
	}
}

type fakeIPVue struct {
	calls []string
	rep   map[string]func() (int, string, error)
}

func (f *fakeIPVue) IPVue(_ context.Context, ip, host string) (int, string, error) {
	f.calls = append(f.calls, ip+" "+host)
	if r, ok := f.rep[ip]; ok {
		return r()
	}
	return 200, "51.15.216.229", nil
}

func TestControleIPVue(t *testing.T) {
	a := inventory.App{Name: "waf-pilote", Hosts: []string{"waf-pilote.incubateur.ademe.dev", "autre.example.org"}}
	f := &fakeIPVue{rep: map[string]func() (int, string, error){
		"192.0.2.1": func() (int, string, error) { return 200, "203.0.113.77", nil },
		"192.0.2.2": func() (int, string, error) { return 200, "172.18.0.4", nil },
		"192.0.2.3": func() (int, string, error) { return 502, "", nil },
		"192.0.2.4": func() (int, string, error) { return 200, "<html>", nil },
		"192.0.2.5": func() (int, string, error) {
			return 0, "", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		},
		"192.0.2.6": func() (int, string, error) { return 200, "::ffff:51.15.216.229", nil },
		"192.0.2.7": func() (int, string, error) { return 200, "127.0.0.1", nil },
	}}
	ecarts, notes, inc, vues := ControleIPVue(context.Background(), f, a,
		[]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8"})
	want := []string{
		"/__waf/ip de waf-pilote.incubateur.ademe.dev sur 192.0.2.1 : rend l'IP forgée par en-tête",
		"sur 192.0.2.2 : rend 172.18.0.4, une IP non publique",
		"sur 192.0.2.3 : HTTP 502 au lieu de 200",
		"sur 192.0.2.4 : la réponse n'est pas une IP",
		"sur 192.0.2.7 : rend 127.0.0.1, une IP non publique",
	}
	if len(ecarts) != len(want) {
		t.Fatalf("écarts : %v", ecarts)
	}
	for i, w := range want {
		if !strings.Contains(ecarts[i], w) {
			t.Fatalf("écart %d : %q, attendu %q", i, ecarts[i], w)
		}
	}
	if inc != 1 || len(notes) != 1 || !strings.Contains(notes[0], "sur 192.0.2.5 : connexion en échec") {
		t.Fatalf("VM injoignable : %v %d", notes, inc)
	}
	if u := ipVuesUniques(vues); strings.Join(u, ",") != "51.15.216.229" || len(vues) != 2 {
		t.Fatalf("IP vues : %v", vues)
	}
	for _, c := range f.calls {
		if !strings.HasSuffix(c, " waf-pilote.incubateur.ademe.dev") {
			t.Fatalf("seul le premier host est sondé : %v", f.calls)
		}
	}

	if e, n, i, v := ControleIPVue(context.Background(), f, inventory.App{Name: "vide"}, []string{"192.0.2.8"}); e != nil || n != nil || i != 0 || v != nil {
		t.Fatal("app sans host sondée")
	}
	if u := ipVuesUniques([]netip.Addr{netip.MustParseAddr("51.15.216.229"), netip.MustParseAddr("51.15.216.1"), netip.MustParseAddr("51.15.216.229")}); strings.Join(u, ",") != "51.15.216.1,51.15.216.229" {
		t.Fatalf("uniques : %v", u)
	}
}
