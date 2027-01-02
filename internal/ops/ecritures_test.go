package ops

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/provision"
)

type fauxCoolify struct {
	provision.API
	apps    []coolify.AppSummary
	deploys []string
	team    []coolify.SharedEnv
	status  string
	err     error
}

func (f *fauxCoolify) GetApplication(context.Context, string) (coolify.Application, error) {
	return coolify.Application{"status": f.status}, nil
}

func (f *fauxCoolify) ListTeamEnvs(context.Context) ([]coolify.SharedEnv, error) {
	return f.team, nil
}

func (f *fauxCoolify) CreateTeamEnv(_ context.Context, w coolify.SharedEnvWrite) error {
	f.team = append(f.team, coolify.SharedEnv{Key: w.Key, Value: coolify.Str{Set: true, Value: w.Value}})
	return f.err
}

func (f *fauxCoolify) ListApplications(context.Context) ([]coolify.AppSummary, error) {
	return f.apps, nil
}

func (f *fauxCoolify) Deploy(_ context.Context, uuid string, force bool) (string, error) {
	f.deploys = append(f.deploys, fmt.Sprintf("%s force=%v", uuid, force))
	return "dep-1", f.err
}

func ecrituresTest(t *testing.T) (*Ecritures, *fauxCoolify, *fauxCoolify) {
	t.Helper()
	lec := &fauxCoolify{apps: []coolify.AppSummary{{UUID: "uuid-tacct", Name: "waf-tacct-1"}}}
	ecr := &fauxCoolify{}
	e := &Ecritures{
		Cfg: Config{
			CoolifyURL: "https://coolify.example.org",
			Stages:     map[string]bool{"prod": true, "preprod": true},
			Provision:  &Provision{Project: "proj", GithubApp: "gh", VMs: map[string]ProvisionVM{"1": {Server: "srv1", Destination: "dst1"}, "preprod": {Server: "srvp", Destination: "dstp"}}},
		},
		Source: func(context.Context) ([]byte, map[string]bool, error) {
			return []byte(testInventory), map[string]bool{"scalingo": true, "koyeb": true}, nil
		},
		Lecture: lec, Ecriture: ecr,
		Maintenant: func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) },
	}
	return e, lec, ecr
}

func remplacerPlan(t *testing.T, compute func(context.Context, provision.API, provision.Config, []inventory.App) (*provision.Plan, error), run func(context.Context, provision.API, provision.Config, []inventory.App, bool, io.Writer) error) {
	t.Helper()
	c, r := computePlan, runProvision
	t.Cleanup(func() { computePlan, runProvision = c, r })
	if compute != nil {
		computePlan = compute
	}
	if run != nil {
		runProvision = run
	}
}

func TestNouvellesEcritures(t *testing.T) {
	base := Config{CoolifyURL: "https://coolify.example.org", CoolifyToken: "lecture", Provision: &Provision{Project: "p", GithubApp: "g", VMs: map[string]ProvisionVM{"1": {Server: "s", Destination: "d"}}}}
	if e, err := NouvellesEcritures(base, env(nil)); e != nil || err != nil {
		t.Fatalf("sans jeton : %v %v", e, err)
	}
	sansProv := base
	sansProv.Provision = nil
	if _, err := NouvellesEcritures(sansProv, env(map[string]string{EnvTokenEcriture: "x"})); err == nil {
		t.Fatal("jeton sans WAF_OPS_PROVISION accepté")
	}
	e, err := NouvellesEcritures(base, env(map[string]string{EnvTokenEcriture: "x"}))
	if err != nil || e == nil {
		t.Fatalf("config valide : %v", err)
	}
}

func TestSourceStricte(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, inventoryCache), []byte(testInventory), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{State: state, Etc: "../..", Inventaire: filepath.Join(t.TempDir(), "absent.yaml")}
	if _, _, err := SourceStricte(cfg)(context.Background()); err == nil {
		t.Fatal("écriture sur l'inventaire en cache")
	}
	if _, _, err := SourceConfig(cfg)(context.Background()); err != nil {
		t.Fatalf("lecture sans le repli du cache : %v", err)
	}
}

func TestCibleRefusee(t *testing.T) {
	e, lec, _ := ecrituresTest(t)
	m, _ := managerTest(e)
	unknown := request(actionDeploy, `{"vm":"1","force":false}`)
	unknown.Target = "inconnue"
	if _, err := m.Plan(context.Background(), secops, unknown); code(err) != "not_found" {
		t.Errorf("app absente de l'inventaire : %v", err)
	}
	if _, err := m.Plan(context.Background(), secops, request(actionDeploy, `{"vm":"preprod","force":false}`)); code(err) != "invalid_params" {
		t.Errorf("VM d'un autre stage : %v", err)
	}
	lec.apps = nil
	if _, err := m.Plan(context.Background(), secops, request(actionDeploy, `{"vm":"1","force":false}`)); err == nil {
		t.Error("deploy d'une ressource absente de Coolify accepté")
	}
}
