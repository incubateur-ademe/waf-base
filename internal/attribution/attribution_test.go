package attribution

import (
	"slices"
	"testing"
)

const texteTable = `version: 1
aliases:
  ancien-nom: [alpha]
  commun: [beta, gamma]
unassigned: [ecarte]
`

var startups = []string{"alpha", "beta", "delta-epsilon", "gamma"}

func TestAttribuer(t *testing.T) {
	table, err := Lire([]byte(texteTable))
	if err != nil {
		t.Fatal(err)
	}
	for nom, c := range map[string]struct {
		startups []string
		regle    string
	}{
		"ancien-nom":        {[]string{"alpha"}, Alias},
		"Ancien-Nom-Secnum": {[]string{"alpha"}, Alias},
		"commun-secnum":     {[]string{"beta", "gamma"}, Alias},
		"alpha":             {[]string{"alpha"}, SameName},
		"alpha-preprod":     {[]string{"alpha"}, SameName},
		"alpha-prod-secnum": {nil, New},
		"ecarte":            {nil, Unassigned},
		"ecarte-prod":       {nil, Unassigned},
		"inconnu":           {nil, New},
		"-prod":             {nil, New},
		"":                  {nil, New},
	} {
		s, r := table.Attribuer(nom, startups)
		if !slices.Equal(s, c.startups) || s == nil || r != c.regle {
			t.Errorf("%q : %v %s", nom, s, r)
		}
	}
}

func TestLireRefuse(t *testing.T) {
	for nom, texte := range map[string]string{
		"vide":             "",
		"version":          "version: 2\n",
		"champ inconnu":    "version: 1\nautre: []\n",
		"nom en capitales": "version: 1\naliases: {Alpha: [alpha]}\n",
		"alias sans cible": "version: 1\naliases: {a: []}\n",
		"cible en double":  "version: 1\naliases: {a: [b, b]}\n",
		"deux listes":      "version: 1\naliases: {a: [b]}\nunassigned: [a]\n",
		"deux documents":   "version: 1\n---\nversion: 1\n",
	} {
		if _, err := Lire([]byte(texte)); err == nil {
			t.Errorf("%s : accepté", nom)
		}
	}
}
