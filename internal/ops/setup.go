package ops

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/operation"
	"github.com/incubateur-ademe/waf-base/internal/policy"
	"github.com/incubateur-ademe/waf-base/internal/provision"
	"github.com/incubateur-ademe/waf-base/internal/render"
	"github.com/incubateur-ademe/waf-base/internal/selftest"
)

const (
	actionSetUpstream = "waf.set_upstream"
	actionLock        = "waf.lock"
	actionCheck       = "waf.check"

	stepVariable    = "Enregistrement de la variable"
	stepReadBack    = "Relecture de la variable"
	stepContainer   = "État du conteneur"
	stepCertificate = "Certificat"
	stepBenign      = "Requête ordinaire"
	stepAttack      = "Attaque canonique"
)

func (e *Ecritures) appTarget(ctx context.Context, name string) (inventory.App, error) {
	raw, platforms, err := e.Source(ctx)
	if err != nil {
		return inventory.App{}, err
	}
	inv, err := inventory.Load(raw, platforms)
	if err != nil {
		return inventory.App{}, fmt.Errorf("inventaire : %v", err)
	}
	for _, app := range inv.Apps {
		if app.Name != name {
			continue
		}
		if !e.Cfg.Stages[app.Stage] {
			return inventory.App{}, operation.Invalid("target", fmt.Sprintf("stage %s non traité par ce waf-ops", app.Stage))
		}
		return app, nil
	}
	return inventory.App{}, operation.NotFound(fmt.Sprintf("app %q absente de l'inventaire", name))
}

func (e *Ecritures) teamVariable(ctx context.Context, key, comment string, value func() string) (operation.Draft, error) {
	team, err := teamMap(ctx, e.Lecture)
	if err != nil {
		return operation.Draft{}, err
	}
	if _, exists := team[key]; exists {
		return operation.Draft{}, operation.NoChange(fmt.Sprintf("la variable d'équipe %s existe déjà, sa valeur se modifie dans Coolify", key))
	}
	return operation.Draft{
		Changes: []operation.Change{{Label: "Variable d'équipe " + key, After: ptr("créée")}},
		Base:    key,
		Steps:   []string{stepVariable, stepReadBack},
		Run: func(ctx context.Context, t *operation.Tracker) (operation.Outcome, error) {
			if err := e.Ecriture.CreateTeamEnv(ctx, coolify.SharedEnvWrite{Key: key, Value: value(), Comment: comment}); err != nil {
				return operation.Outcome{}, failStep(t, stepVariable, err)
			}
			t.Step(stepVariable, operation.OK, key+" créée")
			team, err := teamMap(ctx, e.Lecture)
			if err != nil {
				return operation.Outcome{}, failStep(t, stepReadBack, err)
			}
			if _, exists := team[key]; !exists {
				return operation.Outcome{}, checkFailed(t, stepReadBack, key+" absente de Coolify après son enregistrement")
			}
			t.Step(stepReadBack, operation.OK, key+" présente dans Coolify")
			return operation.Outcome{Details: "variable d'équipe " + key + " créée"}, nil
		},
	}, nil
}

func (e *Ecritures) prepareSetUpstream(ctx context.Context, _ operation.Caller, r operation.Request) (operation.Draft, error) {
	var p struct {
		URL string `json:"url"`
	}
	if err := readParams(r.Params, &p); err != nil {
		return operation.Draft{}, err
	}
	if p.URL == "" {
		return operation.Draft{}, operation.Invalid("url", "requis")
	}
	app, err := e.appTarget(ctx, r.Target)
	if err != nil {
		return operation.Draft{}, err
	}
	pol, err := policy.Load(filepath.Join(e.Cfg.Etc, "policy"))
	if err != nil {
		return operation.Draft{}, err
	}
	if !pol.OrigineAdmise(app.Platform, p.URL) {
		return operation.Draft{}, operation.Invalid("url", fmt.Sprintf("origine refusée pour la plateforme %s", app.Platform))
	}
	return e.teamVariable(ctx, "UPSTREAM_"+app.EnvSuffix(), "origine de "+app.Name, func() string { return p.URL })
}

func (e *Ecritures) prepareLock(ctx context.Context, _ operation.Caller, r operation.Request) (operation.Draft, error) {
	if err := readParams(r.Params, &struct{}{}); err != nil {
		return operation.Draft{}, err
	}
	app, err := e.appTarget(ctx, r.Target)
	if err != nil {
		return operation.Draft{}, err
	}
	if app.Platform != "scalingo" {
		return operation.Draft{}, operation.Invalid("target", "le verrouillage ne concerne que les apps Scalingo")
	}
	if !app.Live {
		return operation.Draft{}, operation.Invalid("target", "app pas encore en service (live: false)")
	}
	draft, err := e.teamVariable(ctx, "LOCK_"+app.EnvSuffix(), "date du verrouillage de "+app.Name, func() string {
		return e.Maintenant().UTC().Format(time.RFC3339)
	})
	if err != nil {
		return operation.Draft{}, err
	}
	draft.Notes = []string{"L'audit horaire vérifie ensuite que le firewall Scalingo n'admet que les WAF."}
	return draft, nil
}

func (e *Ecritures) prepareCheck(ctx context.Context, _ operation.Caller, r operation.Request) (operation.Draft, error) {
	var p struct {
		VM string `json:"vm"`
	}
	if err := readParams(r.Params, &p); err != nil {
		return operation.Draft{}, err
	}
	inv, app, _, err := e.target(ctx, r.Target, p.VM)
	if err != nil {
		return operation.Draft{}, err
	}
	vm, ok := inv.VM(p.VM)
	if !ok {
		return operation.Draft{}, operation.Invalid("vm", "VM absente de l'inventaire")
	}
	addr := vm.IP
	if _, balanced := inv.LoadBalancer(vm.Stage); balanced {
		addr = vm.PrivateIP
	}
	if addr == "" {
		return operation.Draft{}, operation.Invalid("vm", "adresse de la VM absente de l'inventaire")
	}
	host := app.Canonical
	if host == "" {
		host = app.Hosts[0]
	}
	name := provision.ResourceName(app, p.VM)
	uuid, err := e.uuid(ctx, name)
	if err != nil {
		return operation.Draft{}, targetError(err)
	}
	return operation.Draft{
		Changes: []operation.Change{{Label: "Contrôle hors trafic", After: ptr(name)}},
		Notes:   []string{"Le contrôle envoie une requête ordinaire et une attaque de test à la VM, sans passer par le DNS."},
		Base:    uuid,
		Steps:   []string{stepContainer, stepCertificate, stepBenign, stepAttack},
		Run: func(ctx context.Context, t *operation.Tracker) (operation.Outcome, error) {
			return e.runCheck(ctx, t, app, uuid, addr, host)
		},
	}, nil
}

func (e *Ecritures) runCheck(ctx context.Context, t *operation.Tracker, app inventory.App, uuid, addr, host string) (operation.Outcome, error) {
	resource, err := e.Lecture.GetApplication(ctx, uuid)
	if err != nil {
		return operation.Outcome{}, failStep(t, stepContainer, err)
	}
	status, _ := resource["status"].(string)
	if status != "running:healthy" {
		return operation.Outcome{}, checkFailed(t, stepContainer, fmt.Sprintf("conteneur pas sain dans Coolify (statut %q)", status))
	}
	t.Step(stepContainer, operation.OK, "conteneur sain")

	client := e.Sonde.client(addr, host)
	code, err := get(ctx, client, host)
	var invalid *tls.CertificateVerificationError
	switch {
	case errors.As(err, &invalid) && app.Live:
		return operation.Outcome{}, checkFailed(t, stepCertificate, "certificat refusé pour "+host)
	case errors.As(err, &invalid):
		// Let's Encrypt ne délivre le certificat qu'après la bascule DNS. La VM est jointe par son
		// adresse et aucun secret n'est envoyé.
		probe := e.Sonde
		probe.TLS = &tls.Config{InsecureSkipVerify: true}
		client = probe.client(addr, host)
		t.Step(stepCertificate, operation.Skipped, "pas encore délivré, attendu avant la bascule DNS")
		code, err = get(ctx, client, host)
	case err == nil:
		t.Step(stepCertificate, operation.OK, "certificat valide pour "+host)
	}
	if err != nil {
		return operation.Outcome{}, noAnswer(t, stepBenign)
	}

	if app.Edge == render.EdgeCloudflare || app.Edge == render.EdgeProxy {
		if code != http.StatusForbidden {
			return operation.Outcome{}, checkFailed(t, stepBenign, fmt.Sprintf("HTTP %d sans l'en-tête du proxy, 403 attendu", code))
		}
		t.Step(stepBenign, operation.OK, "refusée sans l'en-tête du proxy, comme attendu")
		t.Step(stepAttack, operation.Skipped, "non vérifiable sans EDGE_SECRET")
		return operation.Outcome{Details: "conteneur sain, accès direct refusé, attaque canonique non vérifiée"}, nil
	}

	if code == http.StatusForbidden || code >= http.StatusInternalServerError {
		return operation.Outcome{}, checkFailed(t, stepBenign, fmt.Sprintf("HTTP %d sur une requête ordinaire", code))
	}
	t.Step(stepBenign, operation.OK, fmt.Sprintf("HTTP %d", code))

	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return operation.Outcome{}, failStep(t, stepAttack, err)
	}
	var passed []string
	variants := selftest.Variants(selftest.Key(), hex.EncodeToString(nonce), http.MethodGet)
	for _, v := range variants {
		req, err := selftest.Request("https://"+host, host, "/", v)
		if err != nil {
			return operation.Outcome{}, failStep(t, stepAttack, err)
		}
		code, err := send(client, req.WithContext(ctx))
		if err != nil {
			return operation.Outcome{}, noAnswer(t, stepAttack)
		}
		if code != http.StatusForbidden {
			passed = append(passed, fmt.Sprintf("%s (HTTP %d)", v.Name, code))
		}
	}
	if len(passed) > 0 {
		return operation.Outcome{}, checkFailed(t, stepAttack, "attaque non bloquée : "+strings.Join(passed, ", "))
	}
	t.Step(stepAttack, operation.OK, fmt.Sprintf("%d variantes bloquées en 403", len(variants)))
	return operation.Outcome{Details: "conteneur sain, requête ordinaire admise, attaque canonique bloquée"}, nil
}

func get(ctx context.Context, client *http.Client, host string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return 0, err
	}
	return send(client, req)
}

func send(client *http.Client, req *http.Request) (int, error) {
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSondeBody))
	return resp.StatusCode, nil
}

func checkFailed(t *operation.Tracker, step, message string) error {
	t.Step(step, operation.Failed, message)
	return operation.Upstream(message)
}

func noAnswer(t *operation.Tracker, step string) error {
	const message = "la VM n'a pas répondu en HTTPS"
	t.Step(step, operation.NoResponse, message)
	return operation.Upstream(message)
}
