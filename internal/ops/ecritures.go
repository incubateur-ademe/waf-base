package ops

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/cloudflare"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

const (
	EnvTokenEcriture = "COOLIFY_TOKEN_ECRITURE"
	// Une écriture dépasse le délai d'un navigateur qui abandonne : elle va au
	// bout même si la requête est coupée, dans cette limite.
	dureeEcriture = 3 * time.Minute
)

var runProvision = provision.Run

// Deployeur lance le déploiement d'une app Coolify.
type Deployeur interface {
	Deploy(ctx context.Context, uuid string, force bool) (string, error)
}

// APIEcriture : ce que le jeton d'écriture permet.
type APIEcriture interface {
	provision.API
	Deployeur
}

// Ecritures porte les écritures de l'API /v1. Le jeton de lecture calcule les
// plans ; seule l'exécution d'un plan passe par le jeton d'écriture.
type Ecritures struct {
	Cfg        Config
	Source     SourceAjout
	Lecture    provision.API
	Ecriture   APIEcriture
	Cloudflare func(token string) (cloudflare.API, error)
	Sonde      Sonde
	Maintenant func() time.Time
	// Refresh régénère le relevé servi par GET /v1/wafs. nil : rien à régénérer.
	Refresh func(context.Context)

	mu sync.Mutex
}

// NouvellesEcritures : nil sans COOLIFY_TOKEN_ECRITURE ni WAF_OPS_PROVISION,
// l'API reste alors en lecture seule.
func NouvellesEcritures(cfg Config, getenv func(string) string) (*Ecritures, error) {
	tok := strings.TrimSpace(getenv(EnvTokenEcriture))
	if tok == "" {
		return nil, nil
	}
	if cfg.Provision == nil {
		return nil, fmt.Errorf("%s posé sans WAF_OPS_PROVISION", EnvTokenEcriture)
	}
	lec, err := coolify.New(cfg.CoolifyURL, cfg.CoolifyToken)
	if err != nil {
		return nil, err
	}
	ecr, err := coolify.New(cfg.CoolifyURL, tok)
	if err != nil {
		return nil, fmt.Errorf("%s : %v", EnvTokenEcriture, err)
	}
	return &Ecritures{
		Cfg: cfg, Source: SourceStricte(cfg), Lecture: lec, Ecriture: ecr,
		Cloudflare: func(t string) (cloudflare.API, error) { return cloudflare.New(t) },
		Maintenant: time.Now,
	}, nil
}

// erreurCible désigne le champ de la demande qui ne va pas. Son texte ne cite
// que la demande et l'inventaire : il peut être rendu tel quel.
type erreurCible struct{ champ, msg string }

func (e *erreurCible) Error() string { return e.msg }

// cible lit l'app et la VM demandées et vérifie que l'app va sur cette VM.
func (e *Ecritures) cible(ctx context.Context, appName, vmName string) (inventory.Inventory, inventory.App, ProvisionVM, error) {
	var zero inventory.App
	raw, platforms, err := e.Source(ctx)
	if err != nil {
		return inventory.Inventory{}, zero, ProvisionVM{}, err
	}
	inv, err := inventory.Load(raw, platforms)
	if err != nil {
		return inventory.Inventory{}, zero, ProvisionVM{}, fmt.Errorf("inventaire : %v", err)
	}
	var app *inventory.App
	for i := range inv.Apps {
		if inv.Apps[i].Name == appName {
			app = &inv.Apps[i]
		}
	}
	if app == nil {
		return inv, zero, ProvisionVM{}, &erreurCible{"app", fmt.Sprintf("app %q absente de l'inventaire", appName)}
	}
	vm, ok := inv.VM(vmName)
	if !ok {
		return inv, zero, ProvisionVM{}, &erreurCible{"vm", fmt.Sprintf("VM %q absente de l'inventaire", vmName)}
	}
	if vm.Stage != app.Stage {
		return inv, zero, ProvisionVM{}, &erreurCible{"vm", fmt.Sprintf("app %s en stage %s, VM %s en stage %s", app.Name, app.Stage, vm.Name, vm.Stage)}
	}
	if !e.Cfg.Stages[vm.Stage] {
		return inv, zero, ProvisionVM{}, &erreurCible{"vm", fmt.Sprintf("stage %s non traité par ce waf-ops", vm.Stage)}
	}
	pv, ok := e.Cfg.Provision.VMs[vm.Name]
	if !ok {
		return inv, zero, ProvisionVM{}, &erreurCible{"vm", fmt.Sprintf("VM %s absente de WAF_OPS_PROVISION", vm.Name)}
	}
	return inv, *app, pv, nil
}

// configApp : la config de wafgen provision --app <app> pour une VM.
func (e *Ecritures) configApp(inv inventory.Inventory, app inventory.App, pv ProvisionVM, vm string) (provision.Config, error) {
	cfg := configVM(*e.Cfg.Provision, pv, vm, e.Cfg.CoolifyURL, "", inv)
	if app.Edge == render.EdgeCloudflare && len(app.EdgeZones) > 0 {
		if e.Cfg.Opt.CloudflareToken == "" {
			return cfg, fmt.Errorf("%s manquant, requis pour les edge_zones de %s", cloudflare.TokenEnv, app.Name)
		}
		cf, err := e.Cloudflare(e.Cfg.Opt.CloudflareToken)
		if err != nil {
			return cfg, err
		}
		cfg.Cloudflare = cf
	}
	return cfg, nil
}

// uuid cherche la ressource par son nom, sur le jeton de lecture.
func (e *Ecritures) uuid(ctx context.Context, nom string) (string, error) {
	l, err := e.Lecture.ListApplications(ctx)
	if err != nil {
		msg, _ := planProbleme(err)
		return "", fmt.Errorf("liste des apps Coolify : %s", msg)
	}
	var trouve []string
	for _, a := range l {
		if a.Name == nom {
			trouve = append(trouve, a.UUID)
		}
	}
	switch len(trouve) {
	case 0:
		return "", &erreurCible{"vm", fmt.Sprintf("%s absente de Coolify : provision d'abord", nom)}
	case 1:
		return trouve[0], nil
	}
	return "", &erreurCible{"vm", fmt.Sprintf("%d apps Coolify nommées %s : rien n'est lancé", len(trouve), nom)}
}
