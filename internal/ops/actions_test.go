package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/api"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/operation"
	"github.com/incubateur-ademe/waf-base/internal/provision"
)

var secops = operation.Caller{User: "alice", Role: operation.RoleSecops}

func managerTest(e *Ecritures) (*operation.Manager, *bytes.Buffer) {
	var log bytes.Buffer
	startups := func(context.Context, string) ([]string, error) { return []string{"tacct"}, nil }
	return e.manager(startups, slog.New(slog.NewJSONHandler(&log, nil))), &log
}

func request(action, params string) operation.Request {
	startup := "tacct"
	return operation.Request{Action: action, Startup: &startup, Target: "tacct", Params: json.RawMessage(params)}
}

func code(err error) string {
	var known *operation.Error
	if errors.As(err, &known) {
		return known.Code
	}
	return ""
}

func finish(t *testing.T, m *operation.Manager, id string) operation.Operation {
	t.Helper()
	for range 200 {
		op, err := m.Get(secops, id)
		if err != nil {
			t.Fatal(err)
		}
		if op.EndedAt != nil {
			return op
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("opération jamais terminée")
	return operation.Operation{}
}

func TestDeployAction(t *testing.T) {
	e, _, ecr, _ := ecrituresTest(t)
	m, _ := managerTest(e)
	ctx := context.Background()
	r := request(actionDeploy, `{"vm":"1","force":true}`)

	if _, err := m.Plan(ctx, operation.Caller{User: "bob", Role: "team"}, r); code(err) != "forbidden" {
		t.Fatalf("hors secops : %v", err)
	}
	p, err := m.Plan(ctx, secops, r)
	if err != nil {
		t.Fatal(err)
	}
	wrong, right := "autre", "tacct"
	if _, err := m.Start(ctx, secops, p.ID, &wrong); code(err) != "confirmation_mismatch" {
		t.Fatalf("confirmation fausse : %v", err)
	}
	if len(ecr.deploys) != 0 {
		t.Fatal("déploiement lancé sans confirmation")
	}
	op, err := m.Start(ctx, secops, p.ID, &right)
	if err != nil {
		t.Fatal(err)
	}
	if op = finish(t, m, op.ID); op.Status != operation.Succeeded || len(ecr.deploys) != 1 {
		t.Fatalf("statut %s, déploiements %v", op.Status, ecr.deploys)
	}
	if _, err := m.Start(ctx, secops, p.ID, &right); code(err) != "plan_used" {
		t.Fatalf("plan rejoué : %v", err)
	}
}

func TestActionParams(t *testing.T) {
	e, _, _, _ := ecrituresTest(t)
	m, _ := managerTest(e)
	for _, r := range []operation.Request{
		request(actionDeploy, `{"vm":"1"}`),
		request(actionDeploy, `{"vm":"99","force":false}`),
		request(actionProvision, `{}`),
		request(actionProvision, `{"vm":"1","extra":1}`),
	} {
		if _, err := m.Plan(context.Background(), secops, r); code(err) != "invalid_params" {
			t.Errorf("%s %s : %v", r.Action, r.Params, err)
		}
	}
}

func TestProvisionAction(t *testing.T) {
	e, _, _, _ := ecrituresTest(t)
	m, log := managerTest(e)
	ctx := context.Background()
	const value = "valeur-confidentielle"
	applied, value2 := 0, value
	remplacerPlan(t, func(context.Context, provision.API, provision.Config, []inventory.App) (*provision.Plan, error) {
		return &provision.Plan{Apps: []provision.AppPlan{{
			Name: "waf-tacct-1", UUID: "uuid-tacct",
			Envs: []provision.EnvChange{{Key: "WAF_EDGE_SECRET", Old: value, New: value2}},
		}}}, nil
	}, func(_ context.Context, _ provision.API, _ provision.Config, _ []inventory.App, apply bool, w io.Writer) error {
		if apply {
			applied++
		}
		return errors.New("échec avec " + value)
	})
	confirm := "tacct"

	stale, err := m.Plan(ctx, secops, request(actionProvision, `{"vm":"1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(stale); strings.Contains(string(b), value) || !strings.Contains(string(b), "WAF_EDGE_SECRET") {
		t.Fatalf("plan rendu : %s", b)
	}
	value2 = "changée-entre-temps"
	if _, err := m.Start(ctx, secops, stale.ID, &confirm); code(err) != "plan_changed" || applied != 0 {
		t.Fatalf("plan périmé : %v, appliqué %d fois", err, applied)
	}

	p, err := m.Plan(ctx, secops, request(actionProvision, `{"vm":"1"}`))
	if err != nil {
		t.Fatal(err)
	}
	op, err := m.Start(ctx, secops, p.ID, &confirm)
	if err != nil {
		t.Fatal(err)
	}
	op = finish(t, m, op.ID)
	if op.Status != operation.Failed || applied != 1 {
		t.Fatalf("statut %s, appliqué %d fois", op.Status, applied)
	}
	if b, _ := json.Marshal(op); strings.Contains(string(b), value) {
		t.Fatalf("erreur brute rendue : %s", b)
	}
	if !strings.Contains(log.String(), `"action":"waf.provision"`) {
		t.Fatalf("audit absent : %s", log)
	}
}

func TestCheckApp(t *testing.T) {
	e, _, _, _ := ecrituresTest(t)
	check := checkApp(e.Source)
	ok := api.AppCheck{App: "exemple", Stage: "preprod", Repo: "incubateur-ademe/exemple", Branch: "main", Platform: "scalingo", Hosts: []string{"exemple.test.fr"}}
	res, err := check(context.Background(), ok)
	if err != nil || !res.Valid || res.Block == nil || !strings.Contains(*res.Block, "exemple") {
		t.Fatalf("entrée valide : %+v, %v", res, err)
	}
	cf := ok
	cf.Edge, cf.EdgeZones = "cloudflare", []string{"test.fr"}
	res, err = check(context.Background(), cf)
	if err != nil || !res.Valid || !strings.Contains(*res.Block, "edge: cloudflare") {
		t.Fatalf("edge cloudflare : %+v, %v", res, err)
	}
	if len(res.Files) != len(kit) || len(res.VMs) == 0 || len(res.DNS) != 1 || len(res.NextSteps) != 6 || len(res.Changelog) != len(res.VMs) {
		t.Fatalf("suite de l'ajout : %+v", res)
	}
	for name, change := range map[string]func(*api.AppCheck){
		"plateforme absente":  func(c *api.AppCheck) { c.Platform = "" },
		"app déjà présente":   func(c *api.AppCheck) { c.App = "tacct" },
		"deux hôtes en un":    func(c *api.AppCheck) { c.Hosts = []string{"a.test.fr,b.test.fr"} },
		"edge inconnu":        func(c *api.AppCheck) { c.Edge = "aucun" },
		"zones sans edge":     func(c *api.AppCheck) { c.EdgeZones = []string{"test.fr"} },
		"host_header inconnu": func(c *api.AppCheck) { c.HostHeader = "autre" },
	} {
		c := ok
		change(&c)
		res, err := check(context.Background(), c)
		if err != nil || res.Valid || res.Block != nil || res.NextSteps != nil || len(res.Messages) == 0 {
			t.Errorf("%s : %+v, %v", name, res, err)
		}
	}
}
