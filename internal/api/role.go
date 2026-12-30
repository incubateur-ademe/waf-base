package api

import (
	"slices"
	"strings"

	"github.com/incubateur-ademe/waf-base/internal/attribution"
)

const Organisation = "incubateur-ademe"

const (
	RoleSecops = "secops"
	RoleTeam   = "team"
	RoleMember = "member"
	RoleNone   = "none"
)

// StartupsDe rend les startups des équipes nommées <startup>-admin.
func StartupsDe(equipes []string) []string {
	startups := []string{}
	for _, e := range equipes {
		if s, ok := strings.CutSuffix(e, "-admin"); ok && attribution.NomValide(s) {
			startups = append(startups, s)
		}
	}
	slices.Sort(startups)
	return slices.Compact(startups)
}

// droits applique la section 3 du contrat : la première ligne qui correspond
// donne le rôle.
func droits(groupes []string) (role string, startups []string) {
	var equipes []string
	secops, externe := false, false
	for _, g := range groupes {
		org, equipe, ok := strings.Cut(g, ":")
		if !ok || org != Organisation {
			continue
		}
		if equipe == "secops" {
			secops = true
		}
		if strings.HasSuffix(equipe, "-ext") {
			externe = true
		}
		equipes = append(equipes, equipe)
	}
	startups = StartupsDe(equipes)
	switch {
	case secops:
		return RoleSecops, startups
	case len(startups) > 0:
		return RoleTeam, startups
	case externe:
		return RoleNone, startups
	}
	return RoleMember, startups
}
