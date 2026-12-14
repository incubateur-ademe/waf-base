package runner

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/policy"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

// Clé secrète IAM factice : un UUID, comme une vraie.
const cleIAM = "0b4e8f1c-5a2d-4c3e-9f7a-1d2b3c4d5e6f"

const gatewayScaleway = "https://lvaoprodgateway-nginx.functions.fnc.fr-par.scw.cloud"

func TestInputsScalewayServerless(t *testing.T) {
	pol, err := policy.Load("../../policy")
	if err != nil {
		t.Fatal(err)
	}
	p := Paths{Etc: t.TempDir()}
	if err := os.Mkdir(filepath.Join(p.Etc, "tenant"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		nom, upstream, hostHeader, jeton, erreur string
	}{
		{nom: "conteneur privé, Host amont", upstream: gatewayScaleway, hostHeader: "upstream", jeton: cleIAM},
		{nom: "clé en majuscules", upstream: gatewayScaleway, hostHeader: "upstream", jeton: strings.ToUpper(cleIAM)},
		{nom: "Host du visiteur", upstream: gatewayScaleway, hostHeader: "visitor", jeton: cleIAM, erreur: `WAF_HOST_HEADER "visitor" : upstream attendu pour la plateforme scaleway-serverless`},
		{nom: "sans clé", upstream: gatewayScaleway, hostHeader: "upstream", erreur: "ORIGIN_TOKEN manquant ou invalide pour une origine scaleway-serverless"},
		{nom: "access key à la place de la clé secrète", upstream: gatewayScaleway, hostHeader: "upstream", jeton: "SCWABCDEFGHIJKLMNOPQ", erreur: "ORIGIN_TOKEN manquant ou invalide"},
		{nom: "clé suivie d'un saut de ligne", upstream: gatewayScaleway, hostHeader: "upstream", jeton: cleIAM + "\n", erreur: "ORIGIN_TOKEN manquant ou invalide"},
		{nom: "référence d'équipe non résolue", upstream: gatewayScaleway, hostHeader: "upstream", jeton: "{{team.ORIGIN_TOKEN_QFDMOD}}", erreur: "ORIGIN_TOKEN contient encore « {{ »"},
		{nom: "endpoint privé .internal", upstream: "https://abc.def.internal", hostHeader: "upstream", jeton: cleIAM, erreur: "hors des motifs de policy/origines.yaml"},
		{nom: "autre région", upstream: "https://lvaoprodgateway-nginx.functions.fnc.nl-ams.scw.cloud", hostHeader: "upstream", jeton: cleIAM, erreur: "hors des motifs de policy/origines.yaml"},
	}
	for _, c := range cases {
		t.Run(c.nom, func(t *testing.T) {
			for k, v := range map[string]string{
				"WAF_TENANT": "qfdmod", "WAF_HOSTS": "quefairedemesdechets.ademe.fr", "UPSTREAM": c.upstream,
				"WAF_PLATFORM": render.PlatformScalewayServerless, "WAF_HOST_HEADER": c.hostHeader, "ORIGIN_TOKEN": c.jeton,
				"WAF_CEILINGS": "", "WAF_CRS_PLUGINS": "", "WAF_DETECTION_UNTIL": "", "WAF_FORCE_DETECTION": "",
				"WAF_UNINSPECTED_PATHS": "", "WAF_CANONICAL_HOST": "", "WAF_EDGE": "", "WAF_EDGE_SECRET": "",
			} {
				t.Setenv(k, v)
			}
			in, err := Inputs(p, pol, nil, time.Now())
			if c.erreur != "" {
				if err == nil || !strings.Contains(err.Error(), c.erreur) {
					t.Fatalf("erreur = %v, attendu %q", err, c.erreur)
				}
				if strings.Contains(err.Error(), cleIAM) {
					t.Fatalf("clé dans l'erreur : %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if in.Platform != render.PlatformScalewayServerless || in.HostHeader != "upstream" || in.Upstream != c.upstream {
				t.Fatalf("Input = %+v", in)
			}
		})
	}
}

// Le jeton part dans l'en-tête de sa plateforme, et dans celui-là seul.
func TestOriginCheckJeton(t *testing.T) {
	t.Setenv("ORIGIN_TOKEN", cleIAM)
	for _, c := range []struct{ platform, entete string }{
		{"scalingo", ""},
		{"koyeb", "X-Ademe-Waf"},
		{render.PlatformScalewayServerless, "X-Auth-Token"},
	} {
		t.Run(c.platform, func(t *testing.T) {
			var vu http.Header
			var host string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				vu, host = r.Header.Clone(), r.Host
			}))
			defer srv.Close()
			in := &render.Input{Platform: c.platform, HostHeader: "upstream", Hosts: []string{"site.example.org"}, Upstream: srv.URL}
			if err := originCheck(in, func(string, ...any) {}); err != nil {
				t.Fatal(err)
			}
			for _, h := range []string{"X-Ademe-Waf", "X-Auth-Token"} {
				want := ""
				if h == c.entete {
					want = cleIAM
				}
				if got := vu.Get(h); got != want {
					t.Errorf("%s = %q, attendu %q", h, got, want)
				}
			}
			if host != strings.TrimPrefix(srv.URL, "http://") {
				t.Errorf("Host = %q, attendu l'hôte amont", host)
			}
		})
	}
	for _, status := range []int{401, 403} {
		in := &render.Input{Platform: render.PlatformScalewayServerless, HostHeader: "upstream", Hosts: []string{"site.example.org"}}
		_, err := hostVuParOrigine(in, status, "forbidden")
		if err == nil || !strings.Contains(err.Error(), "clé IAM refusée par Scaleway") {
			t.Errorf("statut %d : erreur = %v, attendu le refus de la clé", status, err)
		}
	}
}

// Conf rendue chargée dans Caddy : ce que reçoit un conteneur Scaleway. Le
// serveur fait confiance aux plages privées (Traefik) : sans la règle posée par
// reverseProxy, le X-Forwarded-Host forgé ici atteindrait l'origine.
func TestScalewayServerlessDansCaddy(t *testing.T) {
	t.Setenv("ORIGIN_TOKEN", cleIAM)
	var mu sync.Mutex
	type vue struct {
		host string
		h    http.Header
	}
	var vus []vue
	var upstream string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		vus = append(vus, vue{r.Host, r.Header.Clone()})
		mu.Unlock()
		if r.URL.Path == "/redirige" {
			http.Redirect(w, r, upstream+"/cible", http.StatusFound)
		}
	}))
	defer origin.Close()
	upstream = origin.URL
	base, _ := caddyApp(t, origin.URL, t.TempDir(), func(in *render.Input) {
		in.Platform = render.PlatformScalewayServerless
		in.HostHeader = "upstream"
	})

	cl := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	do := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		req.Host = "edge.example.org"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", "attaquant.example")
		req.Header.Set("X-Auth-Token", "jeton-du-visiteur")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	if resp := do("/"); resp.StatusCode != 200 {
		t.Fatalf("statut %d, 200 attendu", resp.StatusCode)
	}
	mu.Lock()
	if len(vus) != 1 {
		t.Fatalf("%d requêtes à l'origine, 1 attendue", len(vus))
	}
	v := vus[0]
	mu.Unlock()
	if v.host == "edge.example.org" || !strings.HasPrefix(v.host, "127.0.0.1") {
		t.Errorf("Host reçu = %q, attendu l'hôte amont", v.host)
	}
	if got := v.h.Get("X-Forwarded-Host"); got != "edge.example.org" {
		t.Errorf("X-Forwarded-Host = %q, attendu le host du visiteur, celui du visiteur ignoré", got)
	}
	if got := v.h.Values("X-Auth-Token"); len(got) != 1 || got[0] != cleIAM {
		t.Errorf("X-Auth-Token = %q, attendu la seule clé du WAF", got)
	}
	if v.h.Get("X-Ademe-Waf") != "" {
		t.Errorf("X-Ademe-Waf envoyé à une origine Scaleway")
	}

	// L'origine redirige vers son propre nom : le visiteur ne doit pas le voir.
	if loc := do("/redirige").Header.Get("Location"); loc != "/cible" {
		t.Errorf("Location = %q, attendu /cible", loc)
	}
}
