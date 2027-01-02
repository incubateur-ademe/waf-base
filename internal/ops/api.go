package ops

import (
	"cmp"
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

// releve range ce qui cite des adresses et des ressources internes dans
// Details et Fleet, que l'API ne sert qu'à secops.
func releve(p Page) api.Releve {
	r := api.Releve{CheckedAt: p.Controle.A, Items: make([]api.Waf, 0, len(p.Apps)), Fleet: fleet(p)}
	for _, a := range p.Apps {
		w := api.Waf{
			App: a.Nom, Stage: a.Stage, Live: a.Live, Mode: a.Mode,
			Hosts:     append([]string{}, a.Hosts...),
			Gaps:      append([]string{}, a.Ecarts...),
			Instances: make([]api.Instance, 0, len(a.VMs)),
			Details:   details(a),
		}
		for _, v := range a.VMs {
			w.Instances = append(w.Instances, api.Instance{VM: v.Nom, Served: v.Servi})
		}
		for _, d := range a.DNS {
			w.DNS = append(w.DNS, api.DNSRecord{Host: d.Host, Type: d.Type, Value: d.Valeur, Cloudflare: d.Cloudflare, State: d.Etat, Valid: !d.KO})
		}
		if d := a.Depot; d != nil {
			w.ParanoiaBlocking, w.ParanoiaDetection, w.Threshold = d.BlockingPL, d.DetectionPL, d.Seuil
			for _, x := range d.Exclusions {
				w.Exclusions = append(w.Exclusions, api.Exclusion{Directive: strings.TrimSpace(x.Directive + " " + x.Opts), Reason: x.Raison})
			}
			if d.Defaut.Events > 0 || len(d.Zones) > 0 {
				w.RateLimits = &api.RateLimits{Default: api.RateLimit{Events: d.Defaut.Events, Window: d.Defaut.Window}}
				for _, z := range d.Zones {
					w.RateLimits.Zones = append(w.RateLimits.Zones, api.RateZone{Name: z.Name, Paths: z.Paths, Methods: z.Methods, Events: z.Events, Window: z.Window, Reason: z.Reason})
				}
			}
		}
		r.Items = append(r.Items, w)
	}
	return r
}

var lockAPI = map[string]string{"posée": "set", "non posée": "unset"}

var etapeAPI = map[string]string{etapeOK: "ok", etapeKO: "failed", etapeAttente: "waiting"}

func details(a VueApp) *api.Details {
	d := &api.Details{Platform: a.Plateforme, ModeUntil: a.Echeance, Lock: cmp.Or(lockAPI[a.Lock], "unknown"), Notes: a.Notes}
	for _, e := range a.Checklist {
		d.Checklist = append(d.Checklist, api.Check{Name: e.Nom, Status: cmp.Or(etapeAPI[e.Statut], "unknown"), Detail: e.Detail})
	}
	for _, v := range a.VMs {
		i := api.InstanceDetail{VM: v.Nom, IP: v.IP, Resource: v.Ressource, LogsURL: v.Logs, RefusalsURL: v.Refus, GraphsURL: v.Graphs}
		if t := v.Trafic; t != nil {
			i.Traffic = &api.Traffic{Requests: t.Requetes, Status403: t.R403, Status429: t.R429, Status5xx: t.R5xx}
		}
		d.Instances = append(d.Instances, i)
	}
	if a.Repo == "" {
		return d
	}
	d.Repo = &api.Repo{Name: a.Repo, Branch: a.Branche, Folder: a.Dossier}
	if v := a.Depot; v != nil {
		d.Repo.Commit, d.Repo.Lint, d.Repo.Errors = v.Commit, v.Lint, v.Erreurs
		if v.PR != nil {
			d.Repo.PullRequest = &api.PullRequest{Number: v.PR.Numero, URL: v.PR.URL, Title: v.PR.Titre, Author: v.PR.Auteur, CommittedAt: v.PR.Date}
		}
	}
	return d
}

func fleet(p Page) *api.Fleet {
	f := &api.Fleet{
		Stages:      append([]string{}, p.Stages...),
		ReposReadAt: p.DepotsA,
		Tasks:       make([]api.Task, 0, len(p.Taches)),
		VMs:         make([]api.VM, 0, len(p.VMs)),
		OtherGaps:   append([]string{}, p.Autres...),
		Errors:      append([]string{}, p.Erreurs...),
	}
	if p.Controle.Erreur != "" {
		f.Errors = append(f.Errors, p.Controle.Erreur)
	}
	for _, t := range p.Taches {
		f.Tasks = append(f.Tasks, api.Task{Name: t.Nom, CheckedAt: t.A, Gaps: t.Ecarts, Error: t.Erreur})
	}
	for _, v := range p.VMs {
		vm := api.VM{Name: v.Nom, Stage: v.Stage, IP: v.IP, Base: v.Base, Resources: v.Ressources, Gaps: append([]string{}, v.Ecarts...)}
		if v.Repartiteur != "aucun" {
			vm.LoadBalancer = v.Repartiteur
		}
		f.VMs = append(f.VMs, vm)
	}
	return f
}
