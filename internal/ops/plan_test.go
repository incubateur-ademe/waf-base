package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/provision"
)

type apiTrace struct {
	provision.API
	nom   string
	trace *[]string
}

func (a apiTrace) note(m string) { *a.trace = append(*a.trace, a.nom+":"+m) }
func (a apiTrace) ListApplicationEnvs(context.Context, string) ([]coolify.Env, error) {
	a.note("ListApplicationEnvs")
	return nil, nil
}
func (a apiTrace) GetApplication(context.Context, string) (coolify.Application, error) {
	a.note("GetApplication")
	return coolify.Application{}, nil
}
func (a apiTrace) UpdateApplication(context.Context, string, map[string]any) error {
	a.note("UpdateApplication")
	return nil
}
func (a apiTrace) UpsertApplicationEnvs(context.Context, string, []coolify.EnvWrite) error {
	a.note("UpsertApplicationEnvs")
	return nil
}

func TestLectureEcritureSepareLesJetons(t *testing.T) {
	var trace []string
	api := lectureEcriture{lectureSeule{apiTrace{nom: "lecture", trace: &trace}}, apiTrace{nom: "ecriture", trace: &trace}}
	ctx := context.Background()
	_, _ = api.ListApplicationEnvs(ctx, "u")
	_, _ = api.GetApplication(ctx, "u")
	_ = api.UpdateApplication(ctx, "u", nil)
	_ = api.UpsertApplicationEnvs(ctx, "u", nil)
	want := []string{"lecture:ListApplicationEnvs", "lecture:GetApplication", "ecriture:UpdateApplication", "ecriture:UpsertApplicationEnvs"}
	if strings.Join(trace, ",") != strings.Join(want, ",") {
		t.Fatalf("trace %v, attendu %v", trace, want)
	}
}
