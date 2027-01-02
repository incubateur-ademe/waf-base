package ops

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/cloudflare"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
)

const Usage = `wafgen ops [controle | audit | certificats | github | cloudflare | status | fgp-scopes]

  (sans argument)  boucle : contrôle toutes les 5 minutes, audit toutes les heures, pulse updown,
                   état dans WAF_OPS_STATE
  controle         un contrôle : notes et écarts sur la sortie, code 1 s'il y a un écart ; pas de pulse
  audit            un audit depuis les curseurs de l'état, sans les avancer ni écrire l'état ; pas de pulse
  certificats      copie d'acme.json et poussées prévues, à blanc : rien n'est poussé ; pas de pulse
  github           un audit GitHub, en lecture ; pas de pulse
  cloudflare       un audit Cloudflare, en lecture ; pas de pulse
  status           page de statut HTML sur la sortie, depuis l'état, waf.json et les variables
                   d'équipe ; la boucle l'écrit dans WAF_OPS_STATE/index.html après chaque audit,
                   et la sert sur WAF_OPS_STATUT_ADDR si elle est posée
  fgp-scopes       demandes de blobs d'API de lecture, une par région, au format de /api/generate de FGP

Contrôle : pour chaque app live et Scalingo des stages traités, règles du
firewall égales aux IP des VM de son stage si LOCK_<APP> est posée, et chaque
host rattaché à l'app en host_header visitor.

Audit : Activity Scalingo de chaque app depuis l'audit précédent (règles et
domaines ajoutés ou retirés, SCALINGO_FORBIDDEN_PAGE_URL), puis, si l'app est
verrouillée, 403 du firewall sur son origine ; DNS de chaque host vers le
répartiteur de son stage, ou ses VM sans répartiteur (ou Cloudflare en edge) ;
certificat servi par chaque VM, par son IP privée derrière un répartiteur, et
par le répartiteur, à plus de 21 jours de l'échéance ; plan de provision vide
sur chaque VM, si
WAF_OPS_PROVISION est posée. Ses écarts restent dans le pulse jusqu'à l'audit
suivant.

Tâches facultatives, lancées si leurs variables sont posées : copie
quotidienne d'acme.json des VM de WAF_OPS_ACME_VMS, celles qui émettent les
certificats, et poussée des certificats sur Scalingo (WAF_OPS_ACME_SSH_KEY,
WAF_OPS_ACME_KNOWN_HOSTS, WAF_OPS_ACME_VMS, WAF_OPS_FGP_ECRITURE ; à blanc tant
que WAF_OPS_CERTS_POUSSEE ne vaut pas « oui ») ; audit GitHub horaire (WAF_OPS_GITHUB_APP_ID, WAF_OPS_GITHUB_APP_KEY) ;
audit Cloudflare horaire (CLOUDFLARE_API_TOKEN) ; page de statut servie en
HTTP sur WAF_OPS_STATUT_ADDR (« :3000 »), avec WAF_OPS_STATUT_URL, son URL
publique derrière le forward-auth : chaque contrôle la demande sans session,
et une réponse 2xx est un écart. Une config incomplète n'est
pas lancée et chaque pulse le dit, sans arrêter les autres contrôles.

Environnement : COOLIFY_URL, COOLIFY_TOKEN (read:sensitive, pour UPSTREAM_<APP>),
WAF_OPS_STAGES (prod, preprod, ou les deux séparés par une virgule),
WAF_OPS_FGP ({"url", "api": {"<région>": "<blob>"}}), WAF_OPS_FGP_KEY,
WAF_OPS_PULSE_URL (boucle), WAF_OPS_INVENTAIRE (inventaire de main),
WAF_OPS_PROVISION ({"project", "environment", "github_app", "base_ref", "vms":
{"<vm>": {"server", "destination", "base_ref"}}}, facultative),
WAF_OPS_ETC (/etc/waf), WAF_OPS_STATE (/var/lib/waf-ops).`

var nowFunc = time.Now

// Main lance la commande ops. ctx s'annule à SIGTERM : la boucle s'arrête entre
// deux passages.
func Main(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ops", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, Usage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmd := ""
	if fs.NArg() > 0 {
		cmd = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("argument inattendu : %s", fs.Arg(1))
	}
	mode := ModeBoucle
	switch cmd {
	case "":
	case "controle", "audit", "certificats", "github", "cloudflare", "status":
		mode = ModeControle
	case "fgp-scopes":
		mode = ModeScopes
	default:
		fs.Usage()
		return flag.ErrHelp
	}
	cfg, err := LoadConfig(getenv, mode)
	if err != nil {
		return err
	}
	cl, err := coolify.New(cfg.CoolifyURL, cfg.CoolifyToken)
	if err != nil {
		return err
	}
	if mode == ModeScopes {
		s, err := Scopes(ctx, cfg, cl)
		if err != nil {
			return err
		}
		return writeScopes(stdout, s)
	}
	fgp := NewFGPClient(cfg.FGP)
	d := Deps{Coolify: cl, Scalingo: fgp, Origine: Sonde{}, DNS: net.DefaultResolver, Certs: TLSServi{}, IPVue: IPServie{}, Provision: cl, Domaines: fgp, Now: nowFunc}
	if cfg.Opt.CloudflareToken != "" {
		cf, err := cloudflare.New(cfg.Opt.CloudflareToken)
		if err != nil {
			return err
		}
		d.Cloudflare = cf
	}
	if cfg.Opt.Prometheus != nil {
		d.Trafic = ClientProm{P: *cfg.Opt.Prometheus}
	}
	if cmd == "status" {
		e, err := LireEtat(cfg.State)
		if err != nil {
			return err
		}
		p, err := Statut(ctx, cfg, d, e)
		if err != nil {
			return err
		}
		return RenderStatut(stdout, p)
	}
	if mode == ModeControle {
		var r Rapport
		switch cmd {
		case TacheCertificats, TacheGitHub, TacheCloudflare:
			if msg, ko := cfg.Opt.Erreurs[cmd]; ko {
				return fmt.Errorf("%s : configuration : %s", cmd, msg)
			}
			switch cmd {
			case TacheCertificats:
				r, err = CopieCertificats(ctx, cfg, d, true)
			case TacheGitHub:
				r, err = GitHub(ctx, cfg, d)
			default:
				r, err = Cloudflare(ctx, cfg, d)
			}
		case "audit":
			e, lerr := LireEtat(cfg.State)
			if lerr != nil {
				return lerr
			}
			if last, ok := e.Taches["audit"]; ok {
				fmt.Fprintf(stdout, "dernier audit de la boucle : %s, %d écart(s)\n", last.A.UTC().Format(time.RFC3339), len(last.Ecarts))
				for _, x := range last.Ecarts {
					fmt.Fprintf(stdout, "  écart gardé dans le pulse : %s\n", x)
				}
				if last.Erreur != "" {
					fmt.Fprintf(stdout, "  erreur gardée dans le pulse : %s\n", last.Erreur)
				}
				fmt.Fprintln(stdout, "audit de maintenant :")
			}
			r, _, err = Audit(ctx, cfg, d, e.Taches["audit"].Curseurs)
		default:
			r, err = Controle(ctx, cfg, d)
		}
		for _, n := range r.Notes {
			fmt.Fprintf(stdout, "note : %s\n", n)
		}
		for _, e := range r.Ecarts {
			fmt.Fprintf(stdout, "écart : %s\n", e)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%d app(s) contrôlée(s), %d écart(s)\n", r.Apps, len(r.Ecarts))
		if len(r.Ecarts) > 0 {
			return fmt.Errorf("%d écart(s)", len(r.Ecarts))
		}
		return nil
	}
	l := log.New(stderr, "wafgen ops: ", 0)
	l.Printf("boucle : stages %v, contrôle toutes les %s, audit toutes les %s", cfg.StageList(), Interval, PeriodeAudit)
	ts, absentes := Taches(cfg, d)
	noms := make([]string, 0, len(ts))
	for _, t := range ts {
		noms = append(noms, t.Nom)
	}
	l.Printf("tâches : %s", strings.Join(noms, ", "))
	if len(absentes) > 0 {
		l.Printf("tâches sans configuration, non lancées : %s", strings.Join(absentes, ", "))
	}
	ko := make([]string, 0, len(cfg.Opt.Erreurs))
	for nom := range cfg.Opt.Erreurs {
		ko = append(ko, nom)
	}
	sort.Strings(ko)
	for _, nom := range ko {
		l.Printf("%s : configuration : %s", nom, cfg.Opt.Erreurs[nom])
	}
	var ecr *Ecritures
	if cfg.Opt.StatutAddr != "" || cfg.Opt.API != nil {
		var err error
		ecr, err = NouvellesEcritures(cfg, getenv, stdout)
		switch {
		case err != nil:
			l.Printf("écritures non servies : %v", err)
			ecr = nil
		case ecr != nil:
			cfg.Ecritures = true
			ecr.Refresh = func(ctx context.Context) {
				ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
				defer cancel()
				if err := refreshStatut(ctx, cfg, d); err != nil {
					l.Printf("relevé non régénéré après une écriture : %v", err)
				}
			}
			l.Printf("écritures Provision et Déployer servies")
		}
	}
	if cfg.Opt.StatutAddr != "" {
		go ServirStatut(ctx, cfg.Opt.StatutAddr, HandlerConsole(cfg.State, SourceConfig(cfg), ecr), l.Printf)
	}
	if cfg.Opt.API != nil {
		h, stop := HandlerAPI(cfg, ecr, stderr, stdout)
		defer stop()
		go servirSur(ctx, "API /v1", cfg.Opt.API.Addr, h, l.Printf)
	}
	o := &Runner{Cfg: cfg, Deps: d, Pulse: HTTPPulse{URL: cfg.PulseURL}, Logf: l.Printf, Taches: ts}
	o.Boucle(ctx, Interval)
	l.Printf("arrêt")
	return nil
}
