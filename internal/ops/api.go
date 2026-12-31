package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/api"
	"github.com/incubateur-ademe/waf-base/internal/attribution"
	"github.com/incubateur-ademe/waf-base/internal/ghaudit"
	"github.com/incubateur-ademe/waf-base/internal/identite"
	"github.com/incubateur-ademe/waf-base/internal/memo"
)

const (
	EnvAPIAddr      = "WAF_OPS_API_ADDR"
	EnvAPIAlias     = "WAF_OPS_API_ALIAS"
	EnvAPIOAuth2URL = "WAF_OPS_API_OAUTH2_URL"
	EnvAPICookie    = "WAF_OPS_API_OAUTH2_COOKIE"

	oauth2URLParDefaut    = "https://auth.interne.incubateur.ademe.dev/oauth2/auth"
	oauth2CookieParDefaut = "_oauth2_proxy_gh"

	optAPI    = "api"
	wafsFile  = "wafs.json"
	dureeMemo = time.Minute
)

// API : config de l'API /v1, lue par la console OPS. Elle a son propre port,
// que Traefik ne connaît pas.
type API struct {
	Addr      string
	Alias     ghaudit.Fichier
	OAuth2URL string
	Cookie    string
}

func chargerAPI(getenv func(string) string, github *ghaudit.Config) (*API, error) {
	get := func(k string) string { return strings.TrimSpace(getenv(k)) }
	a := &API{Addr: get(EnvAPIAddr), OAuth2URL: get(EnvAPIOAuth2URL), Cookie: get(EnvAPICookie)}
	alias := get(EnvAPIAlias)
	if a.Addr == "" && alias == "" {
		if a.OAuth2URL != "" || a.Cookie != "" {
			return nil, fmt.Errorf("%s et %s absents", EnvAPIAddr, EnvAPIAlias)
		}
		return nil, nil
	}
	if a.Addr == "" || alias == "" {
		return nil, fmt.Errorf("%s et %s vont ensemble", EnvAPIAddr, EnvAPIAlias)
	}
	if _, _, err := net.SplitHostPort(a.Addr); err != nil {
		return nil, fmt.Errorf("%s : <hôte>:<port> attendu", EnvAPIAddr)
	}
	f, err := ghaudit.LireFichierDe(alias)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", EnvAPIAlias, err)
	}
	a.Alias = f
	if a.OAuth2URL == "" {
		a.OAuth2URL = oauth2URLParDefaut
	}
	u, err := url.Parse(a.OAuth2URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("%s : URL https attendue", EnvAPIOAuth2URL)
	}
	if a.Cookie == "" {
		a.Cookie = oauth2CookieParDefaut
	}
	if github == nil {
		return nil, fmt.Errorf("%s et %s valides requis pour lire la table et les équipes", ghaudit.EnvAppID, ghaudit.EnvAppKey)
	}
	return a, nil
}

// HandlerAPI suppose cfg.Opt.API et cfg.Opt.GitHub non nil : chargerAPI refuse
// l'un sans l'autre.
//
// ecr nil : les routes d'écriture répondent qu'elles sont indisponibles. La
// fonction rendue marque comme interrompues les opérations que l'arrêt coupe.
func HandlerAPI(cfg Config, ecr *Ecritures, journal, audit io.Writer) (http.Handler, func()) {
	a, gh := *cfg.Opt.API, *cfg.Opt.GitHub
	l := slog.New(slog.NewJSONHandler(journal, nil))
	echec := func(source string) func(error) {
		return func(err error) { l.Error("source illisible", "source", source, "erreur", err.Error()) }
	}
	h := &api.Handler{
		Identite: &identite.Verificateur{
			URL: a.OAuth2URL, Cookie: a.Cookie, Duree: dureeMemo, Maintenant: time.Now,
			HTTP: &http.Client{
				Timeout:       5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		},
		Alias: &memo.Valeur[attribution.Table]{
			Lire: func(ctx context.Context) (attribution.Table, error) {
				b, err := gh.Contenu(ctx, a.Alias)
				if err != nil {
					return attribution.Table{}, err
				}
				return attribution.Lire(b)
			},
			Duree: dureeMemo, Secours: time.Hour, Attente: 10 * time.Second, Maintenant: time.Now, Echec: echec("alias"),
		},
		Startups: &memo.Valeur[[]string]{
			Lire: func(ctx context.Context) ([]string, error) {
				equipes, err := gh.Equipes(ctx)
				if err != nil {
					return nil, err
				}
				s := api.StartupsDe(equipes)
				if len(s) == 0 {
					return nil, errors.New("aucune équipe <startup>-admin lue")
				}
				return s, nil
			},
			Duree: dureeMemo, Secours: time.Hour, Attente: 10 * time.Second, Maintenant: time.Now, Echec: echec("equipes"),
		},
		Wafs: func() (api.Releve, error) { return api.LireReleve(filepath.Join(cfg.State, wafsFile)) },
		Log:  l,

		CheckApp: checkApp(SourceConfig(cfg)),
	}
	if ecr == nil {
		return h.Routes(), func() {}
	}
	m := ecr.manager(h.StartupsOf, slog.New(slog.NewJSONHandler(audit, nil)))
	h.Operations = m
	return h.Routes(), m.Shutdown
}

// releve reprend les écarts de la page, jamais ses notes : elles citent des
// adresses et des ressources internes que les équipes n'ont pas à voir.
func releve(p Page) api.Releve {
	r := api.Releve{CheckedAt: p.Controle.A, Items: make([]api.Waf, 0, len(p.Apps))}
	for _, a := range p.Apps {
		w := api.Waf{
			App: a.Nom, Stage: a.Stage, Live: a.Live, Mode: a.Mode,
			Hosts:     append([]string{}, a.Hosts...),
			Gaps:      append([]string{}, a.Ecarts...),
			Instances: make([]api.Instance, 0, len(a.VMs)),
		}
		for _, v := range a.VMs {
			w.Instances = append(w.Instances, api.Instance{VM: v.Nom, Served: v.Servi})
		}
		if d := a.Depot; d != nil {
			w.ParanoiaBlocking, w.ParanoiaDetection, w.Threshold = d.BlockingPL, d.DetectionPL, d.Seuil
			for _, x := range d.Exclusions {
				w.Exclusions = append(w.Exclusions, api.Exclusion{Directive: strings.TrimSpace(x.Directive + " " + x.Opts), Reason: x.Raison})
			}
		}
		r.Items = append(r.Items, w)
	}
	return r
}
