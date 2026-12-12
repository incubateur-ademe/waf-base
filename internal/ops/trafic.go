package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	EnvPrometheusURL      = "WAF_OPS_PROMETHEUS_URL"
	EnvPrometheusUser     = "WAF_OPS_PROMETHEUS_USER"
	EnvPrometheusPassword = "WAF_OPS_PROMETHEUS_PASSWORD"
	// Clé des erreurs de config dans Optionnelles.Erreurs.
	optPrometheus = "prometheus"
	// Le trafic public de Caddy, comme le dashboard waf : srv1 sert :8080, et
	// srv0 les sondes internes.
	requeteTrafic  = `sum by (app, code) (increase(caddy_http_request_duration_seconds_count{job="waf", server="srv1"}[24h]))`
	maxReponseProm = 4 << 20
)

type Prometheus struct {
	URL, User, Password string
}

func chargerPrometheus(getenv func(string) string) (*Prometheus, error) {
	get := func(k string) string { return strings.TrimSpace(getenv(k)) }
	p := Prometheus{URL: get(EnvPrometheusURL), User: get(EnvPrometheusUser), Password: get(EnvPrometheusPassword)}
	if p.URL == "" && p.User == "" && p.Password == "" {
		return nil, nil
	}
	if p.URL == "" || p.User == "" || p.Password == "" {
		return nil, fmt.Errorf("%s, %s et %s vont ensemble", EnvPrometheusURL, EnvPrometheusUser, EnvPrometheusPassword)
	}
	u, err := url.Parse(p.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, fmt.Errorf("%s : URL http(s)://<hôte>[:port] attendue, sans identifiant", EnvPrometheusURL)
	}
	p.URL = strings.TrimSuffix(u.String(), "/")
	return &p, nil
}

// Chiffres : requêtes servies sur 24 h, toutes et par code.
type Chiffres struct {
	Requetes, R403, R429, R5xx int
}

type Trafic interface {
	Trafic24h(ctx context.Context) (map[string]Chiffres, error)
}

type ClientProm struct {
	P    Prometheus
	HTTP *http.Client
}

// Trafic24h rend les chiffres de chaque ressource WAF (label app de
// waf-metrics), en une requête.
func (c ClientProm) Trafic24h(ctx context.Context) (map[string]Chiffres, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.P.URL+"/api/v1/query?"+url.Values{"query": {requeteTrafic}}.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("Prometheus : requête invalide")
	}
	req.SetBasicAuth(c.P.User, c.P.Password)
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("Prometheus sans réponse : %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReponseProm))
	if err != nil {
		return nil, fmt.Errorf("Prometheus : réponse illisible")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Prometheus : HTTP %d", resp.StatusCode)
	}
	return lireTrafic(b)
}

func lireTrafic(b []byte) (map[string]Chiffres, error) {
	var r struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil || r.Status != "success" || r.Data.ResultType != "vector" {
		return nil, fmt.Errorf("Prometheus : réponse inattendue")
	}
	out := map[string]Chiffres{}
	for _, s := range r.Data.Result {
		app, code := s.Metric["app"], s.Metric["code"]
		v, ok := s.Value[1].(string)
		if app == "" || !ok {
			continue
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			continue
		}
		n := int(math.Round(f))
		c := out[app]
		c.Requetes += n
		switch {
		case code == "403":
			c.R403 += n
		case code == "429":
			c.R429 += n
		case len(code) == 3 && code[0] == '5':
			c.R5xx += n
		}
		out[app] = c
	}
	return out, nil
}
