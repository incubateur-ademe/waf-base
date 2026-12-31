// Package attribution rattache le nom d'une app aux startups qui en répondent.
package attribution

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	Alias      = "alias"
	SameName   = "same_name"
	Unassigned = "unassigned"
	New        = "new"
)

var (
	formatNom = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	suffixes  = []string{"-secnum", "-prod", "-preprod", "-preview"}
)

func NomValide(s string) bool { return len(s) <= 63 && formatNom.MatchString(s) }

type Table struct {
	Alias        map[string][]string
	NonAttribues []string
}

func Lire(texte []byte) (Table, error) {
	var f struct {
		Version    int                 `yaml:"version"`
		Aliases    map[string][]string `yaml:"aliases"`
		Unassigned []string            `yaml:"unassigned"`
	}
	d := yaml.NewDecoder(bytes.NewReader(texte))
	d.KnownFields(true)
	if err := d.Decode(&f); err != nil {
		return Table{}, fmt.Errorf("table des alias : %w", err)
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Table{}, errors.New("table des alias : un seul document attendu")
	}
	if f.Version != 1 {
		return Table{}, fmt.Errorf("table des alias : version %d inconnue", f.Version)
	}
	verifier := func(ou string, noms []string) error {
		for i, n := range noms {
			if !NomValide(n) {
				return fmt.Errorf("table des alias : nom %q invalide dans %s", n, ou)
			}
			if slices.Contains(noms[:i], n) {
				return fmt.Errorf("table des alias : %q en double dans %s", n, ou)
			}
		}
		return nil
	}
	if err := verifier("unassigned", f.Unassigned); err != nil {
		return Table{}, err
	}
	for _, nom := range slices.Sorted(maps.Keys(f.Aliases)) {
		cibles := f.Aliases[nom]
		if !NomValide(nom) || len(cibles) == 0 {
			return Table{}, fmt.Errorf("table des alias : alias %q invalide", nom)
		}
		if slices.Contains(f.Unassigned, nom) {
			return Table{}, fmt.Errorf("table des alias : %q présent dans les deux listes", nom)
		}
		if err := verifier(nom, cibles); err != nil {
			return Table{}, err
		}
	}
	return Table{Alias: f.Aliases, NonAttribues: f.Unassigned}, nil
}

// Noms rend les noms écrits dans la table, triés.
func (t Table) Noms() []string {
	n := slices.Concat(slices.Collect(maps.Keys(t.Alias)), t.NonAttribues)
	slices.Sort(n)
	return n
}

// Attribuer rend les startups d'un nom et la règle appliquée. startups est la
// liste des startups qui ont un groupe -admin.
func (t Table) Attribuer(nom string, startups []string) ([]string, string) {
	nom = strings.ToLower(nom)
	noms := []string{nom}
	for _, s := range suffixes {
		if court, ok := strings.CutSuffix(nom, s); ok && court != "" {
			noms = append(noms, court)
			break
		}
	}
	for _, n := range noms {
		if cibles, ok := t.Alias[n]; ok {
			return slices.Sorted(slices.Values(cibles)), Alias
		}
		if slices.Contains(startups, n) {
			return []string{n}, SameName
		}
	}
	for _, n := range noms {
		if slices.Contains(t.NonAttribues, n) {
			return []string{}, Unassigned
		}
	}
	return []string{}, New
}
