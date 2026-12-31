package ghaudit

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const maxFichier = 256 << 10

var reFichier = regexp.MustCompile(`^(` + reOwner + `)/(` + reName + `):(` + reFile + `)$`)

// Fichier désigne un fichier YAML de la branche par défaut d'un repo.
type Fichier struct{ Owner, Repo, Chemin string }

// LireFichierDe lit une adresse de la forme owner/repo:chemin.yaml.
func LireFichierDe(s string) (Fichier, error) {
	m := reFichier.FindStringSubmatch(s)
	if m == nil || m[2] == "." || m[2] == ".." {
		return Fichier{}, errors.New("format attendu : owner/repo:chemin.yaml")
	}
	return Fichier{m[1], m[2], m[3]}, nil
}

// Contenu lit f avec un jeton limité à ce repo.
func (cfg Config) Contenu(ctx context.Context, f Fichier) ([]byte, error) {
	cfg = cfg.completer()
	if err := cfg.check(); err != nil {
		return nil, err
	}
	c, depot := cfg.client(), "/repos/"+f.Owner+"/"+f.Repo
	inst, err := cfg.lireInstallation(ctx, c, depot+"/installation", f.Owner)
	if err != nil {
		return nil, err
	}
	jeton, err := cfg.creerJeton(ctx, c, inst, map[string]string{"contents": "read", "metadata": "read"}, f.Repo)
	if err != nil {
		return nil, err
	}
	var r struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
	}
	if err := c.do(ctx, "GET", depot+"/contents/"+f.Chemin, nil, authInstallation, jeton, nil, &r); err != nil {
		return nil, err
	}
	if r.Type != "file" || r.Encoding != "base64" || r.Size > maxFichier {
		return nil, fmt.Errorf("%s : fichier illisible ou trop gros", f.Chemin)
	}
	b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(r.Content, "\n", ""))
	if err != nil || len(b) != r.Size {
		return nil, fmt.Errorf("%s : contenu illisible", f.Chemin)
	}
	return b, nil
}

// Equipes rend les slugs de toutes les équipes de OpsOrg.
func (cfg Config) Equipes(ctx context.Context) ([]string, error) {
	cfg = cfg.completer()
	if err := cfg.check(); err != nil {
		return nil, err
	}
	c := cfg.client()
	inst, err := cfg.lireInstallation(ctx, c, "/orgs/"+cfg.OpsOrg+"/installation", cfg.OpsOrg)
	if err != nil {
		return nil, err
	}
	jeton, err := cfg.creerJeton(ctx, c, inst, map[string]string{"members": "read", "metadata": "read"})
	if err != nil {
		return nil, err
	}
	equipes, err := list[struct {
		Slug string `json:"slug"`
	}](ctx, c, "/orgs/"+cfg.OpsOrg+"/teams", nil, jeton)
	if err != nil {
		return nil, err
	}
	slugs := make([]string, len(equipes))
	for i, e := range equipes {
		slugs[i] = e.Slug
	}
	return slugs, nil
}
