package ops

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/cloudflare"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/identite"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

const (
	EnvTokenEcriture = "COOLIFY_TOKEN_ECRITURE"
	EnvOAuth2URL     = "WAF_OPS_OAUTH2_URL"
	EnvOAuth2Cookie  = "WAF_OPS_OAUTH2_COOKIE"
	defautOAuth2URL  = "https://auth.ops.incubateur.ademe.dev/oauth2/auth"
	defautCookie     = "_oauth2_proxy_ops"
	// Une écriture dépasse le délai d'un navigateur qui abandonne : elle va au
	// bout même si la requête est coupée, dans cette limite.
	dureeEcriture = 3 * time.Minute
	// Un plan affiché il y a plus longtemps se relit avant d'être confirmé.
	dureePlan = 15 * time.Minute
)

var runProvision = provision.Run

//go:embed ecriture.html
var ecritureHTML string

var ecritureTmpl = template.Must(template.New("ecriture").Parse(ecritureHTML))

// Operateur rend l'identité vérifiée de l'auteur d'une requête.
type Operateur interface {
	Operateur(ctx context.Context, r *http.Request) (string, error)
}

// Deployeur lance le déploiement d'une app Coolify.
type Deployeur interface {
	Deploy(ctx context.Context, uuid string, force bool) (string, error)
}

// APIEcriture : ce que le jeton d'écriture permet à la console.
type APIEcriture interface {
	provision.API
	Deployeur
}

// Ecritures sert les boutons Provision et Déployer. Le jeton de lecture calcule
// les plans ; seul le POST confirmé passe par le jeton d'écriture.
type Ecritures struct {
	Cfg        Config
	Source     SourceAjout
	Lecture    provision.API
	Ecriture   APIEcriture
	Identite   Operateur
	Cloudflare func(token string) (cloudflare.API, error)
	Audit      io.Writer
	Sonde      Sonde
	Maintenant func() time.Time
	// Refresh régénère le relevé servi par GET /v1/wafs. nil : rien à régénérer.
	Refresh func(context.Context)

	mu sync.Mutex
	// vus : dernier plan affiché par opérateur, app et VM. Le POST n'applique
	// que ce plan-là ; il reste côté serveur, la page n'en porte aucun dérivé.
	vusMu sync.Mutex
	vus   map[string]planVu
}

type planVu struct {
	texte string
	a     time.Time
}

func cleVu(op, app, vm string) string { return op + "\x00" + app + "\x00" + vm }

func (e *Ecritures) retenir(cle, plan string) {
	e.vusMu.Lock()
	defer e.vusMu.Unlock()
	now := e.Maintenant()
	if e.vus == nil {
		e.vus = map[string]planVu{}
	}
	for k, v := range e.vus {
		if now.Sub(v.a) > dureePlan {
			delete(e.vus, k)
		}
	}
	e.vus[cle] = planVu{plan, now}
}

// dejaVu dit si plan est celui affiché à cet opérateur depuis moins de
// dureePlan, et l'oublie : une confirmation ne sert qu'une fois.
func (e *Ecritures) dejaVu(cle, plan string) bool {
	e.vusMu.Lock()
	defer e.vusMu.Unlock()
	v, ok := e.vus[cle]
	delete(e.vus, cle)
	return ok && v.texte == plan && e.Maintenant().Sub(v.a) <= dureePlan
}

// NouvellesEcritures : nil sans COOLIFY_TOKEN_ECRITURE ni WAF_OPS_PROVISION,
// la console reste alors en lecture seule.
func NouvellesEcritures(cfg Config, getenv func(string) string, audit io.Writer) (*Ecritures, error) {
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
	u := strings.TrimSpace(getenv(EnvOAuth2URL))
	if u == "" {
		u = defautOAuth2URL
	}
	if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
		return nil, fmt.Errorf("%s : URL https attendue", EnvOAuth2URL)
	}
	ck := strings.TrimSpace(getenv(EnvOAuth2Cookie))
	if ck == "" {
		ck = defautCookie
	}
	return &Ecritures{
		Cfg: cfg, Source: SourceStricte(cfg), Lecture: lec, Ecriture: ecr,
		Identite: &identite.Verificateur{
			URL: u, Cookie: ck, Duree: time.Minute, Maintenant: time.Now,
			HTTP: &http.Client{
				Timeout:       5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		},
		Cloudflare: func(t string) (cloudflare.API, error) { return cloudflare.New(t) },
		Audit:      audit,
		Maintenant: time.Now,
	}, nil
}

type vueEcriture struct {
	Action, Titre, Operateur, App, VM, Ressource string
	Force                                        bool
	Plan, Erreur, Resultat                       string
	Confirmable                                  bool
}

func (e *Ecritures) Routes(mux *http.ServeMux) {
	mux.Handle("/provision", e.garde(e.provision))
	mux.Handle("/deployer", e.garde(e.deployer))
}

// garde pose les en-têtes, revalide l'identité auprès d'oauth2-proxy et refuse
// un POST venu d'une autre origine avec le cookie de l'opérateur.
func (e *Ecritures) garde(next func(w http.ResponseWriter, r *http.Request, op string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", ajoutCSP)
		h.Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			h.Set("Allow", "GET, POST")
			http.Error(w, "méthode non permise", http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodPost && !memeOrigine(r) {
			http.Error(w, "requête d'une autre origine", http.StatusForbidden)
			return
		}
		op, err := e.Identite.Operateur(r.Context(), r)
		switch {
		case errors.Is(err, identite.ErrNonConnecte):
			http.Error(w, "connexion requise", http.StatusUnauthorized)
			return
		case err != nil:
			http.Error(w, "vérification de l'identité impossible", http.StatusBadGateway)
			return
		}
		next(w, r, op)
	})
}

func memeOrigine(r *http.Request) bool {
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" {
		return s == "same-origin"
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

// cible lit l'app et la VM demandées et vérifie que l'app va sur cette VM.
// erreurCible désigne le champ de la demande qui ne va pas. Son texte ne cite
// que la demande et l'inventaire : il peut être rendu tel quel.
type erreurCible struct{ champ, msg string }

func (e *erreurCible) Error() string { return e.msg }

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

func (e *Ecritures) provision(w http.ResponseWriter, r *http.Request, op string) {
	v := vueEcriture{Action: "provision", Titre: "Provision", Operateur: op}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return
	}
	v.App, v.VM = r.Form.Get("app"), r.Form.Get("vm")
	inv, app, pv, err := e.cible(r.Context(), v.App, v.VM)
	if err != nil {
		v.Erreur = err.Error()
		e.rendre(w, http.StatusBadRequest, v)
		return
	}
	v.Ressource = provision.ResourceName(app, v.VM)
	cfg, err := e.configApp(inv, app, pv, v.VM)
	if err != nil {
		v.Erreur = err.Error()
		e.rendre(w, http.StatusBadRequest, v)
		return
	}
	apps := []inventory.App{app}
	p, err := computePlan(r.Context(), lectureSeule{e.Lecture}, cfg, apps)
	if err != nil {
		v.Erreur = "plan impossible : " + err.Error()
		e.rendre(w, http.StatusBadGateway, v)
		return
	}
	var pb bytes.Buffer
	provision.Print(&pb, p)
	v.Plan = strings.TrimSpace(pb.String())
	v.Confirmable = p.Changes() > 0
	cle := cleVu(op, app.Name, v.VM)
	if r.Method == http.MethodGet {
		e.retenir(cle, v.Plan)
		e.rendre(w, http.StatusOK, v)
		return
	}
	if !e.dejaVu(cle, v.Plan) {
		e.retenir(cle, v.Plan)
		v.Erreur = "le plan a changé depuis son affichage, ou n'a pas été affiché depuis 15 minutes : rien n'est écrit, relire le plan ci-dessous et confirmer de nouveau"
		e.rendre(w, http.StatusConflict, v)
		return
	}
	if !v.Confirmable {
		v.Erreur = "aucun changement prévu : rien n'est écrit"
		e.rendre(w, http.StatusOK, v)
		return
	}
	if r.PostForm.Get("confirmation") != app.Name {
		v.Erreur = "confirmation absente ou différente du nom de l'app : rien n'est écrit"
		e.rendre(w, http.StatusBadRequest, v)
		return
	}
	if !e.mu.TryLock() {
		v.Erreur = "une autre écriture est en cours : rien n'est écrit"
		e.rendre(w, http.StatusConflict, v)
		return
	}
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), dureeEcriture)
	defer cancel()
	var b bytes.Buffer
	err = runProvision(ctx, lectureEcriture{lectureSeule{e.Lecture}, e.Ecriture}, cfg, apps, true, &b)
	v.Resultat = strings.TrimSpace(b.String())
	e.journal(op, v, err)
	code := http.StatusOK
	if err != nil {
		v.Erreur = err.Error()
		code = http.StatusBadGateway
	}
	e.rendre(w, code, v)
}

func (e *Ecritures) deployer(w http.ResponseWriter, r *http.Request, op string) {
	v := vueEcriture{Action: "deployer", Titre: "Déployer", Operateur: op}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return
	}
	v.App, v.VM = r.Form.Get("app"), r.Form.Get("vm")
	_, app, _, err := e.cible(r.Context(), v.App, v.VM)
	if err != nil {
		v.Erreur = err.Error()
		e.rendre(w, http.StatusBadRequest, v)
		return
	}
	v.Ressource = provision.ResourceName(app, v.VM)
	v.Force = r.Form.Get("force") == "oui"
	uuid, err := e.uuid(r.Context(), v.Ressource)
	if err != nil {
		v.Erreur = err.Error()
		e.rendre(w, http.StatusBadGateway, v)
		return
	}
	if r.Method == http.MethodGet {
		v.Plan = fmt.Sprintf("Déploiement de %s (%s) sur la VM %s, build forcé : %s.", v.Ressource, uuid, v.VM, map[bool]string{true: "oui", false: "non"}[v.Force])
		v.Confirmable = true
		e.rendre(w, http.StatusOK, v)
		return
	}
	if r.PostForm.Get("confirmation") != app.Name {
		v.Erreur = "confirmation absente ou différente du nom de l'app : rien n'est lancé"
		e.rendre(w, http.StatusBadRequest, v)
		return
	}
	if !e.mu.TryLock() {
		v.Erreur = "une autre écriture est en cours : rien n'est lancé"
		e.rendre(w, http.StatusConflict, v)
		return
	}
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), dureeEcriture)
	defer cancel()
	dep, err := e.Ecriture.Deploy(ctx, uuid, v.Force)
	e.journal(op, v, err)
	if err != nil {
		v.Erreur = err.Error()
		e.rendre(w, http.StatusBadGateway, v)
		return
	}
	v.Resultat = fmt.Sprintf("déploiement %s mis en file pour %s", dep, v.Ressource)
	e.rendre(w, http.StatusOK, v)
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

// journal écrit une ligne JSON par écriture, rangée en kind=audit. Ni plan ni
// sortie de provision : ils peuvent citer une valeur littérale.
func (e *Ecritures) journal(op string, v vueEcriture, err error) {
	l := map[string]any{
		"time": e.Maintenant().UTC().Format(time.RFC3339), "kind": "audit", "source": "waf-ops-console",
		"operateur": op, "action": v.Action, "app": v.App, "vm": v.VM, "ressource": v.Ressource, "resultat": "ok",
	}
	if v.Action == "deployer" {
		l["force"] = v.Force
	}
	if err != nil {
		msg, _ := planProbleme(err)
		l["resultat"], l["erreur"] = "echec", propre(msg, 300)
	}
	b, _ := json.Marshal(l)
	_, _ = e.Audit.Write(append(b, '\n'))
}

func (e *Ecritures) rendre(w http.ResponseWriter, code int, v vueEcriture) {
	var b bytes.Buffer
	if err := ecritureTmpl.Execute(&b, v); err != nil {
		http.Error(w, "page non rendue", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(b.Bytes())
}
