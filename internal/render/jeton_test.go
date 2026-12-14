package render

import (
	"reflect"
	"testing"
)

// Chaque plateforme à jeton a son en-tête, posé par set (la valeur d'un
// visiteur est remplacée) ; Scalingo n'en reçoit aucun.
func TestJetonVersOrigine(t *testing.T) {
	cases := []struct {
		platform, upstream, hostHeader, entete, host string
	}{
		{"scalingo", "https://x.osc-fr1.scalingo.io", "visitor", "", "{http.request.host}"},
		{"koyeb", "https://x.koyeb.app", "upstream", "X-Ademe-Waf", "{http.reverse_proxy.upstream.host}"},
		{PlatformScalewayServerless, "https://ns-nginx.functions.fnc.fr-par.scw.cloud", "upstream", "X-Auth-Token", "{http.reverse_proxy.upstream.host}"},
	}
	for _, c := range cases {
		t.Run(c.platform, func(t *testing.T) {
			if got := OriginTokenHeader(c.platform); got != c.entete {
				t.Fatalf("OriginTokenHeader = %q, attendu %q", got, c.entete)
			}
			rp, err := reverseProxy(&Input{Platform: c.platform, Upstream: c.upstream, HostHeader: c.hostHeader})
			if err != nil {
				t.Fatal(err)
			}
			set := rp["headers"].(obj)["request"].(obj)["set"].(obj)
			for _, h := range []string{"X-Ademe-Waf", "X-Auth-Token"} {
				v, ok := set[h]
				if ok != (h == c.entete) {
					t.Errorf("%s posé = %v, attendu %v", h, ok, h == c.entete)
				}
				if ok && !reflect.DeepEqual(v, []string{"{env.ORIGIN_TOKEN}"}) {
					t.Errorf("%s = %v", h, v)
				}
			}
			if !reflect.DeepEqual(set["Host"], []string{c.host}) {
				t.Errorf("Host = %v, attendu %s", set["Host"], c.host)
			}
			// Posé pour Scaleway seul : ailleurs, un proxy de confiance (nginx
			// d'une app edge: proxy) peut porter le sien.
			xfh, ok := set["X-Forwarded-Host"]
			if ok != (c.platform == PlatformScalewayServerless) {
				t.Errorf("X-Forwarded-Host posé = %v", ok)
			}
			if ok && !reflect.DeepEqual(xfh, []string{"{http.request.host}"}) {
				t.Errorf("X-Forwarded-Host = %v", xfh)
			}
		})
	}
}

func TestHostHeaderImpose(t *testing.T) {
	for p, want := range map[string]string{"scalingo": "", "koyeb": "", PlatformScalewayServerless: "upstream"} {
		if got := HostHeaderImpose(p); got != want {
			t.Errorf("%s : %q, attendu %q", p, got, want)
		}
	}
}
