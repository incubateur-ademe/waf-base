package render

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/logging"
	"go.uber.org/zap"
)

func TestLogAcces(t *testing.T) {
	in := testInput(tacctHosts, "tacct.ademe.fr", "upstream")
	b, err := Caddy([]byte(`{"apps":{"http":{"servers":{"srv1":{"listen":[":8080"],"routes":[{"handle":[{"handler":"static_response","status_code":421}]}]}}}}}`), in)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Logs *struct {
						LoggerNames  map[string][]string `json:"logger_names"`
						SkipUnmapped bool                `json:"skip_unmapped_hosts"`
					} `json:"logs"`
					Routes []json.RawMessage `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	srv := cfg.Apps.HTTP.Servers["srv1"]
	if srv.Logs == nil || !srv.Logs.SkipUnmapped || len(srv.Logs.LoggerNames) != len(in.Hosts) {
		t.Fatalf("log d'accès du serveur :8080 : %+v", srv.Logs)
	}
	for _, h := range in.Hosts {
		if !reflect.DeepEqual(srv.Logs.LoggerNames[h], []string{""}) {
			t.Fatalf("host %s absent du log d'accès : %+v", h, srv.Logs.LoggerNames)
		}
	}
	if len(srv.Routes) != 5 {
		t.Fatalf("%d routes, attendu skips, en-têtes, site, 421", len(srv.Routes))
	}
	site, err := json.Marshal(mustSite(t, in))
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(srv.Routes[3], &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(site, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("la route du site doit suivre les routes du log d'accès")
	}

	var routes [2]struct {
		Match  []map[string]json.RawMessage `json:"match"`
		Handle []map[string]any             `json:"handle"`
	}
	for i := range routes {
		if err := json.Unmarshal(srv.Routes[i], &routes[i]); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(routes[i].Handle, []map[string]any{{"handler": "vars", "log_skip": true}}) {
			t.Fatalf("route %d : %s", i, srv.Routes[i])
		}
	}
	var entetes struct {
		Match  []any            `json:"match"`
		Handle []map[string]any `json:"handle"`
	}
	if err := json.Unmarshal(srv.Routes[2], &entetes); err != nil {
		t.Fatal(err)
	}
	if entetes.Match != nil || len(entetes.Handle) != 3 {
		t.Fatalf("route des en-têtes : %s", srv.Routes[2])
	}
	for i, k := range []string{"user_agent", "referer", "content_type"} {
		h := entetes.Handle[i]
		if h["handler"] != "log_append" || h["key"] != k || h["early"] != true {
			t.Fatalf("en-tête %s : %v", k, h)
		}
	}

	var ip caddyhttp.MatchRemoteIP
	if err := json.Unmarshal(routes[0].Match[0]["remote_ip"], &ip); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := ip.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	var path caddyhttp.MatchPath
	if err := json.Unmarshal(routes[1].Match[0]["path"], &path); err != nil {
		t.Fatal(err)
	}
	if err := path.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		pair, uri string
		skip      bool
	}{
		{"127.0.0.1:41000", "/", true},
		{"[::1]:41000", "/", true},
		{"172.30.0.2:41000", "/", false},
		{"172.30.0.2:41000", "/?waf_nonce=abc", false},
		{"172.30.0.2:41000", "/__waf/healthz", true},
		{"172.30.0.2:41000", "/__waf/ip", false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest("GET", "http://tacct.ademe.fr"+c.uri, nil)
		r.RemoteAddr = c.pair
		repl := caddy.NewReplacer()
		ctx := context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl)
		ctx = context.WithValue(ctx, caddyhttp.VarsCtxKey, map[string]any{})
		r = r.WithContext(ctx)
		a, err := ip.MatchWithError(r)
		if err != nil {
			t.Fatal(err)
		}
		p, err := path.MatchWithError(r)
		if err != nil {
			t.Fatal(err)
		}
		if (a || p) != c.skip {
			t.Fatalf("%s %s : skip %v, attendu %v", c.pair, c.uri, a || p, c.skip)
		}
	}

	_, err = Caddy([]byte(`{"apps":{"http":{"servers":{"srv1":{"listen":[":8080"],"logs":{"skip_hosts":["x"]}}}}}}`), in)
	if err == nil || !strings.Contains(err.Error(), "logs") {
		t.Fatalf("bloc logs de la base écrasé : %v", err)
	}
}

func TestMasqueQuery(t *testing.T) {
	var log struct {
		Logs map[string]struct {
			Encoder struct {
				Fields map[string]json.RawMessage `json:"fields"`
			} `json:"encoder"`
		} `json:"logs"`
	}
	b, _ := json.Marshal(edgeLogging())
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	fields := log.Logs["requetes"].Encoder.Fields
	for _, k := range []string{"request>headers", "resp_headers"} {
		if string(fields[k]) != `{"filter":"delete"}` {
			t.Fatalf("%s : %s", k, fields[k])
		}
	}
	if string(fields["referer"]) != string(fields["request>uri"]) {
		t.Fatal("referer et request>uri doivent avoir le même masque")
	}
	var f logging.MultiRegexpFilter
	if err := json.Unmarshal(fields["request>uri"], &f); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := f.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"/":                                    "/",
		"/a/b":                                 "/a/b",
		"/?":                                   "/?",
		"/login?token=s3cr3t":                  "/login?token=REDACTED",
		"/r?a=1&b=&c=x=y":                      "/r?a=REDACTED&REDACTED&c=REDACTED",
		"/r?eyJhbGciOi":                        "/r?REDACTED",
		"/r?a&b&c=1":                           "/r?REDACTED&REDACTED&c=REDACTED",
		"/r?=v":                                "/r?REDACTED",
		"/p?dGVzdA==":                          "/p?REDACTED",
		"/p?a=dGVzdA==":                        "/p?a=REDACTED",
		"/p?x=1#tok":                           "/p?x=REDACTED",
		"/p?#secret":                           "/p?REDACTED",
		"/a&tok=1/b":                           "/a&tok=1/b",
		"/a&b=1/c?d=2":                         "/a&b=1/c?d=REDACTED",
		"/p?a=b?c=d":                           "/p?a=REDACTED",
		"/p?" + strings.Repeat("n", 41) + "=1": "/p?REDACTED",
		"https://x.fr/p?reset=abc&lang=fr":     "https://x.fr/p?reset=REDACTED&lang=REDACTED",
		"/r?x=%26tok%3D1&y":                    "/r?x=REDACTED&REDACTED",
	}
	for in, want := range cases {
		if got := f.Filter(zap.String("uri", in)).String; got != want {
			t.Errorf("%s : %s, attendu %s", in, got, want)
		}
	}
}

func mustSite(t *testing.T, in *Input) obj {
	t.Helper()
	r, err := SiteRoute(in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
