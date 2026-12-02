package ghaudit

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Depot est le waf/ de la branche déployée d'une app, lu pour la page de
// statut : contenu des fichiers que le lint interprète, noms des autres.
type Depot struct {
	Repo     string            `json:"repo"`
	Branche  string            `json:"branche"`
	Dossier  string            `json:"dossier"`
	Commit   string            `json:"commit,omitempty"`
	Noms     []string          `json:"noms,omitempty"`
	Fichiers map[string][]byte `json:"fichiers,omitempty"`
	PR       *PR               `json:"pr,omitempty"`
	Erreurs  []string          `json:"erreurs,omitempty"`
}

// PR est le dernier commit qui touche waf/ et la pull request qu'il ferme,
// Numero à 0 pour un commit poussé hors PR.
type PR struct {
	Numero int       `json:"numero,omitempty"`
	URL    string    `json:"url,omitempty"`
	Titre  string    `json:"titre"`
	Auteur string    `json:"auteur"`
	Commit string    `json:"commit"`
	Date   time.Time `json:"date"`
}

const maxDepotFile = 256 << 10

var (
	depotFiles = []string{"waf.yaml", "coraza/config.conf", "coraza/before.conf", "coraza/after.conf"}
	reSquashPR = regexp.MustCompile(`\(#([1-9][0-9]{0,8})\)\s*$`)
	reMergePR  = regexp.MustCompile(`^Merge pull request #([1-9][0-9]{0,8}) `)
	reSHA1     = regexp.MustCompile(`^` + reSHA + `$`)
)

func (t target) key() string {
	return strings.ToLower(t.repo) + "\x00" + t.branch + "\x00" + t.dir
}

func (a *auditor) depot(t target) *Depot {
	d, ok := a.depots[t.key()]
	if !ok {
		d = &Depot{Repo: t.repo, Branche: t.branch, Dossier: t.dir}
		a.depots[t.key()] = d
	}
	return d
}

func (d *Depot) erreur(format string, args ...any) {
	d.Erreurs = append(d.Erreurs, fmt.Sprintf(format, args...))
}

func (a *auditor) collect(ctx context.Context, tok string, t target, tr gitTree) {
	d := a.depot(t)
	d.Fichiers = map[string][]byte{}
	for _, e := range tr.Entries {
		if e.Type != "tree" {
			d.Noms = append(d.Noms, shown(e.Path))
		}
	}
	for _, name := range depotFiles {
		e, ok := find(tr.Entries, name)
		switch {
		case !ok:
			continue
		case !regular(e):
			d.erreur("%s/%s n'est pas un fichier ordinaire", t.dir, name)
			continue
		case e.Size > maxDepotFile:
			d.erreur("%s/%s dépasse %d Kio, non lu", t.dir, name, maxDepotFile>>10)
			continue
		}
		b, err := a.blob(ctx, tok, t, e)
		if err != nil {
			d.erreur("%s/%s non lu : %v", t.dir, name, err)
			continue
		}
		d.Fichiers[name] = b
	}
}

// lastPR lit le dernier commit de la branche qui touche le dossier : la route
// des PR d'un commit demanderait le droit pull_requests, le message d'un
// squash ou d'un merge porte déjà le numéro.
func (a *auditor) lastPR(ctx context.Context, tok string, t target) {
	var cs []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
			Author  struct {
				Name string    `json:"name"`
				Date time.Time `json:"date"`
			} `json:"author"`
		} `json:"commit"`
		Author *struct {
			Login string `json:"login"`
		} `json:"author"`
	}
	q := url.Values{"path": {t.dir}, "sha": {t.branch}, "per_page": {"1"}}
	d := a.depot(t)
	if err := a.c.do(ctx, http.MethodGet, "/repos/"+t.owner+"/"+t.name+"/commits", q, authInstallation, tok, nil, &cs); err != nil {
		d.erreur("dernier commit de %s/ non lu : %v", t.dir, err)
		return
	}
	if len(cs) == 0 {
		return
	}
	c := cs[0]
	lines := strings.Split(strings.ReplaceAll(c.Commit.Message, "\r\n", "\n"), "\n")
	p := &PR{Titre: lines[0], Auteur: c.Commit.Author.Name, Commit: c.SHA, Date: c.Commit.Author.Date}
	if c.Author != nil && c.Author.Login != "" {
		p.Auteur = c.Author.Login
	}
	if m := reMergePR.FindStringSubmatch(lines[0]); m != nil {
		p.Numero, _ = strconv.Atoi(m[1])
		if len(lines) > 2 && strings.TrimSpace(lines[2]) != "" {
			p.Titre = lines[2]
		}
	} else if m := reSquashPR.FindStringSubmatch(lines[0]); m != nil {
		p.Numero, _ = strconv.Atoi(m[1])
		p.Titre = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(lines[0]), m[0]))
	}
	if p.Numero > 0 {
		p.URL = "https://github.com/" + t.owner + "/" + t.name + "/pull/" + strconv.Itoa(p.Numero)
	}
	p.Titre, p.Auteur = shown(p.Titre), shown(p.Auteur)
	if !reSHA1.MatchString(p.Commit) {
		p.Commit = ""
	}
	d.PR = p
}
