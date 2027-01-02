package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"unicode"

	"github.com/incubateur-ademe/waf-base/internal/api"
	"github.com/incubateur-ademe/waf-base/internal/cloudflare"
	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/operation"
	"github.com/incubateur-ademe/waf-base/internal/provision"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

const (
	actionProvision = "waf.provision"
	actionDeploy    = "waf.deploy"

	stepProvision = "Provision dans Coolify"
	stepDeploy    = "Mise en file du déploiement"
)

// manager construit les écritures de l'API /v1. Elles partagent le verrou des
// boutons de l'ancien écran : une seule écriture à la fois, d'où qu'elle vienne.
func (e *Ecritures) manager(startups func(context.Context, string) ([]string, error), l *slog.Logger) *operation.Manager {
	return &operation.Manager{
		Actions:  map[string]operation.Action{actionProvision: e.prepareProvision, actionDeploy: e.prepareDeploy, actionSetUpstream: e.prepareSetUpstream, actionLock: e.prepareLock, actionCheck: e.prepareCheck},
		Startups: startups,
		Now:      e.Maintenant,
		Log:      l,
		Reserve: func() (func(), bool) {
			if !e.mu.TryLock() {
				return nil, false
			}
			return e.mu.Unlock, true
		},
	}
}

func (e *Ecritures) prepareProvision(ctx context.Context, _ operation.Caller, r operation.Request) (operation.Draft, error) {
	var p struct {
		VM string `json:"vm"`
	}
	if err := readParams(r.Params, &p); err != nil {
		return operation.Draft{}, err
	}
	inv, app, pv, err := e.target(ctx, r.Target, p.VM)
	if err != nil {
		return operation.Draft{}, err
	}
	cfg, err := e.configApp(inv, app, pv, p.VM)
	if err != nil {
		return operation.Draft{}, err
	}
	apps := []inventory.App{app}
	plan, err := computePlan(ctx, lectureSeule{e.Lecture}, cfg, apps)
	if err != nil {
		return operation.Draft{}, publicError(err)
	}
	if plan.Changes() == 0 {
		return operation.Draft{}, operation.NoChange(provision.ResourceName(app, p.VM) + " est conforme à l'inventaire")
	}
	var printed bytes.Buffer
	provision.Print(&printed, plan)
	changes, notes := describe(app, plan)
	return operation.Draft{
		Changes: changes,
		Notes:   notes,
		Confirm: true,
		Base:    printed.String(),
		Steps:   []string{stepProvision},
		Run: func(ctx context.Context, t *operation.Tracker) (operation.Outcome, error) {
			err := runProvision(ctx, lectureEcriture{lectureSeule{e.Lecture}, e.Ecriture}, cfg, apps, true, io.Discard)
			if err != nil {
				return operation.Outcome{}, failStep(t, stepProvision, err)
			}
			t.Step(stepProvision, operation.OK, fmt.Sprintf("%d changement(s) appliqué(s)", len(changes)))
			return operation.Outcome{Details: fmt.Sprintf("vm %s, %d changement(s)", p.VM, len(changes))}, nil
		},
	}, nil
}

func (e *Ecritures) prepareDeploy(ctx context.Context, _ operation.Caller, r operation.Request) (operation.Draft, error) {
	var p struct {
		VM    string `json:"vm"`
		Force *bool  `json:"force"`
	}
	if err := readParams(r.Params, &p); err != nil {
		return operation.Draft{}, err
	}
	if p.Force == nil {
		return operation.Draft{}, operation.Invalid("force", "requis")
	}
	_, app, _, err := e.target(ctx, r.Target, p.VM)
	if err != nil {
		return operation.Draft{}, err
	}
	name := provision.ResourceName(app, p.VM)
	uuid, err := e.uuid(ctx, name)
	if err != nil {
		return operation.Draft{}, targetError(err)
	}
	force := "non"
	if *p.Force {
		force = "oui"
	}
	return operation.Draft{
		Changes: []operation.Change{
			{Label: "Déploiement", After: ptr(name)},
			{Label: "Build forcé", After: ptr(force)},
		},
		Confirm: true,
		Base:    uuid,
		Steps:   []string{stepDeploy},
		Run: func(ctx context.Context, t *operation.Tracker) (operation.Outcome, error) {
			id, err := e.Ecriture.Deploy(ctx, uuid, *p.Force)
			if err != nil {
				return operation.Outcome{}, failStep(t, stepDeploy, err)
			}
			t.Step(stepDeploy, operation.OK, fmt.Sprintf("déploiement %s mis en file", id))
			return operation.Outcome{Details: fmt.Sprintf("vm %s, build forcé : %s, déploiement %s", p.VM, force, id)}, nil
		},
	}, nil
}

// describe ne montre jamais la valeur d'une variable d'environnement, seulement
// son nom. Les champs de l'app Coolify viennent de l'inventaire, sans secret.
func describe(app inventory.App, p *provision.Plan) ([]operation.Change, []string) {
	var changes []operation.Change
	notes := []string{}
	remarks := append([]string{}, p.Notes...)
	created, updated := false, false
	for i := range p.Apps {
		a := &p.Apps[i]
		remarks = append(remarks, a.Notes...)
		if a.Create {
			created = true
			changes = append(changes, operation.Change{Label: "Ressource Coolify", After: ptr(a.Name)})
		} else if a.Changed() {
			updated = true
		}
		for _, f := range a.Fields {
			changes = append(changes, operation.Change{Label: f.Key, Before: optional(f.Old), After: optional(f.New)})
		}
		for _, v := range a.Envs {
			state := "modifiée"
			if v.Old == "(absente)" {
				state = "ajoutée"
			}
			changes = append(changes, operation.Change{Label: "Variable " + v.Key, After: ptr(state)})
		}
		if a.GenSecret {
			changes = append(changes, operation.Change{Label: "Variable d'équipe " + cloudflare.SecretKey(app), After: ptr("créée")})
		}
		for _, r := range a.Rules {
			state := "modifiée"
			if r.Create {
				state = "créée"
			}
			changes = append(changes, operation.Change{Label: fmt.Sprintf("Règle Cloudflare %s, zone %s", r.Ref, r.Zone), After: ptr(state)})
		}
	}
	if created {
		notes = append(notes, "Le provision ne déploie pas : lancer ensuite le premier déploiement.")
	}
	if updated {
		notes = append(notes, "Un redéploiement est nécessaire pour appliquer ces changements.")
	}
	if blocking, total := compteNotes(remarks); total > 0 {
		notes = append(notes, fmt.Sprintf("Remarques de l'audit Coolify : %d, dont %d bloquante(s).", total, blocking))
	}
	return changes, notes
}

func (e *Ecritures) target(ctx context.Context, name, vm string) (inventory.Inventory, inventory.App, ProvisionVM, error) {
	if vm == "" || len(vm) > 32 {
		return inventory.Inventory{}, inventory.App{}, ProvisionVM{}, operation.Invalid("vm", "requis, 32 caractères au plus")
	}
	inv, app, pv, err := e.cible(ctx, name, vm)
	if err != nil {
		return inv, app, pv, targetError(err)
	}
	return inv, app, pv, nil
}

func targetError(err error) error {
	var bad *erreurCible
	if !errors.As(err, &bad) {
		return err
	}
	if bad.champ == "app" {
		return operation.NotFound(bad.msg)
	}
	return operation.Invalid(bad.champ, bad.msg)
}

// publicError ne rend que les erreurs de transport, dont le texte est connu.
// Les autres partent telles quelles : le journal les garde, l'appelant reçoit
// une réponse générique.
func publicError(err error) error {
	var he *coolify.HTTPError
	var ne net.Error
	if errors.As(err, &he) || errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) {
		msg, _ := planProbleme(err)
		return operation.Upstream(msg)
	}
	return err
}

func failStep(t *operation.Tracker, step string, err error) error {
	public := publicError(err)
	var known *operation.Error
	if !errors.As(public, &known) {
		t.Step(step, operation.Failed, "échec, détail dans le journal de waf-ops")
		return err
	}
	result := operation.Failed
	if _, uncertain := planProbleme(err); uncertain {
		result = operation.NoResponse
	}
	t.Step(step, result, known.Detail)
	return public
}

func readParams(raw json.RawMessage, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return operation.Invalid("params", "champs absents, inconnus ou de type incorrect")
	}
	if _, err := d.Token(); err != io.EOF {
		return operation.Invalid("params", "un seul objet attendu")
	}
	return nil
}

// checkApp contrôle une entrée d'inventaire sans rien écrire.
func checkApp(src SourceAjout) func(context.Context, api.AppCheck) (api.AppCheckResult, error) {
	return func(ctx context.Context, c api.AppCheck) (api.AppCheckResult, error) {
		raw, platforms, err := src(ctx)
		if err != nil {
			return api.AppCheckResult{}, err
		}
		res := api.AppCheckResult{Messages: []string{}}
		if !platforms[c.Platform] {
			known := make([]string, 0, len(platforms))
			for p := range platforms {
				known = append(known, p)
			}
			sort.Strings(known)
			res.Messages = append(res.Messages, "platform : valeur attendue parmi "+strings.Join(known, ", "))
		}
		for _, f := range []struct{ name, value string }{{"app", c.App}, {"repo", c.Repo}, {"branch", c.Branch}} {
			if strings.TrimSpace(f.value) == "" {
				res.Messages = append(res.Messages, f.name+" : requis")
			}
		}
		if !singleNames(c.Hosts) {
			res.Messages = append(res.Messages, "hosts : un nom d'hôte par valeur, sans espace ni virgule")
		}
		if !singleNames(c.EdgeZones) {
			res.Messages = append(res.Messages, "edge_zones : une zone par valeur, sans espace ni virgule")
		}
		if c.Edge != "" && c.Edge != render.EdgeCloudflare && c.Edge != render.EdgeProxy {
			res.Messages = append(res.Messages, "edge : cloudflare ou proxy, absent sinon")
		}
		if c.HostHeader != "" && c.HostHeader != hostHeaderVisitor && c.HostHeader != hostHeaderAmont {
			res.Messages = append(res.Messages, "host_header : visitor ou upstream")
		}
		if len(res.Messages) > 0 {
			return res, nil
		}
		v := PreparerAjout(raw, platforms, Demande{
			Nom: c.App, Repo: c.Repo, Branch: c.Branch, Plateforme: c.Platform, Stage: c.Stage, Hosts: strings.Join(c.Hosts, " "),
			Canonical: c.Canonical, Edge: c.Edge, EdgeZones: strings.Join(c.EdgeZones, " "), HostHeader: c.HostHeader,
		})
		res.Messages = append(res.Messages, v.Erreurs...)
		res.Valid = v.Pret && len(v.Erreurs) == 0
		if res.Valid {
			res.Block = &v.Bloc
			addFollowUp(&res, v)
		}
		return res, nil
	}
}

func singleNames(values []string) bool {
	for _, v := range values {
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			return false
		}
	}
	return true
}

func addFollowUp(res *api.AppCheckResult, v VueAjout) {
	res.InventoryURL, res.EnvSuffix, res.NextSteps = v.EditInventaire, v.Suffixe, nextSteps(v)
	for _, f := range v.Fichiers {
		res.Files = append(res.Files, api.AppCheckFile{Path: f.Chemin, Content: f.Contenu})
	}
	for _, vm := range v.VMs {
		res.VMs = append(res.VMs, api.AppCheckVM{Name: vm.Nom, IP: vm.IP, Resource: vm.Ressource})
	}
	for _, d := range v.DNS {
		res.DNS = append(res.DNS, api.AppCheckRecord{Host: d.Host, Type: d.Type, Value: d.Valeur, Cloudflare: d.Cloudflare})
	}
	for _, e := range v.Changelog {
		res.Changelog = append(res.Changelog, api.AppCheckEntry{Path: e.Fichier, Text: e.Texte})
	}
}

func nextSteps(v VueAjout) []string {
	upstream := "Enregistrer la variable d'équipe UPSTREAM_" + v.Suffixe + " : URL de l'origine."
	switch v.Edge {
	case render.EdgeProxy:
		upstream += " Saisir aussi EDGE_SECRET_" + v.Suffixe + " et la transmettre à la startup pour son proxy."
	case render.EdgeCloudflare:
		upstream += " EDGE_SECRET_" + v.Suffixe + " est créée par la provision."
	}
	lock := "Limiter l'origine aux seules IP des VM WAF, par le moyen de la plateforme " + v.D.Plateforme
	if v.D.Plateforme == "scalingo" {
		lock = "Limiter le firewall Scalingo de l'app aux seules IP des VM WAF"
	}
	return []string{
		"Fusionner la PR d'inventaire.",
		upstream,
		"Provisionner l'app sur chaque VM, puis la déployer : la provision ne déploie pas.",
		"Contrôler hors trafic sur chaque VM : conteneur sain, requête ordinaire admise, attaque canonique bloquée.",
		"Poser le DNS, puis passer l'app en live: true par une PR d'inventaire.",
		lock + ", puis enregistrer LOCK_" + v.Suffixe + ".",
	}
}

func ptr(s string) *string { return &s }

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
