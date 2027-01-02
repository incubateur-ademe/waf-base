package ops

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing/fstest"
	"time"

	"github.com/incubateur-ademe/waf-base/internal/coolify"
	"github.com/incubateur-ademe/waf-base/internal/ghaudit"
	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/lint"
	"github.com/incubateur-ademe/waf-base/internal/policy"
	"github.com/incubateur-ademe/waf-base/internal/render"
	"github.com/incubateur-ademe/waf-base/internal/seclang"
	"github.com/incubateur-ademe/waf-base/internal/tenant"
)

const (
	depotsFile = "waf.json"
	indexFile  = "index.html"
	// La page attend la pile d'observabilité (lot 7) pour les colonnes servies
	// par les VM : révision, digest, mode et détection forcée vus côté VM.
	attendObs = "attend la pile obs"
)

//go:embed statut.html
var statutHTML string

var statutTmpl = template.Must(template.New("statut").Funcs(template.FuncMap{
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "jamais"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"part": func(n, total int) string {
		if total == 0 {
			return ""
		}
		return fmt.Sprintf(" (%.1f %%)", 100*float64(n)/float64(total))
	},
	"court": court,
}).Parse(statutHTML))

// Depots est waf.json : le dossier waf/ de chaque app, lu par le dernier
// audit GitHub de la boucle.
type Depots struct {
	A      time.Time                `json:"a"`
	Depots map[string]ghaudit.Depot `json:"depots"`
}

func writeDepots(dir string, a time.Time, d map[string]ghaudit.Depot) error {
	b, err := json.MarshalIndent(Depots{A: a.UTC(), Depots: d}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, depotsFile), append(b, '\n'), 0o600)
}

func lireDepots(dir string) (Depots, error) {
	b, err := os.ReadFile(filepath.Join(dir, depotsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Depots{}, nil
	}
	if err != nil {
		return Depots{}, err
	}
	var d Depots
	if err := json.Unmarshal(b, &d); err != nil {
		return Depots{}, fmt.Errorf("%s : JSON invalide", depotsFile)
	}
	return d, nil
}

type Page struct {
	A        time.Time
	Stages   []string
	Controle EtatControle
	Taches   []VueTache
	DepotsA  time.Time
	Erreurs  []string
	Autres   []string
	VMs      []LigneVM
	Apps     []VueApp
}

type VueTache struct {
	Nom    string
	A      time.Time
	Ecarts int
	Erreur string
}

type VueApp struct {
	Nom, Stage, Plateforme, Repo, Branche, Dossier string
	Hosts                                          []string
	Live                                           bool
	Mode                                           string
	Echeance                                       time.Time
	Lock                                           string
	VMs                                            []VueVM
	Ecarts, Notes                                  []string
	Depot                                          *VueDepot
	DNS                                            []VueDNS
	Checklist                                      []Etape
}

type VueVM struct {
	Nom, IP, Servi, Ressource, Logs, Refus, Graphs string
	Provision, Deployer                            string
	Trafic                                         *Chiffres
}

type VueDepot struct {
	Commit      string
	PR          *ghaudit.PR
	Erreurs     []string
	Lint        []string
	BlockingPL  int
	DetectionPL int
	Seuil       int
	Defaut      tenant.Default
	Zones       []tenant.Zone
	Exclusions  []Exclusion
}

type Exclusion struct {
	Fichier   string
	Ligne     int
	Directive string
	Opts      string
	Raison    string
}

// Statut assemble la page de statut depuis l'état de la boucle, waf.json et
// les variables d'équipe. Il ne fait que lire.
func Statut(ctx context.Context, cfg Config, d Deps, e Etat) (Page, error) {
	p := Page{A: d.Now().UTC(), Stages: cfg.StageList(), Controle: e.Controle}
	noms := make([]string, 0, len(e.Taches))
	for nom := range e.Taches {
		noms = append(noms, nom)
	}
	sort.Strings(noms)
	var ecarts, notes []ligne
	for _, x := range e.Controle.Ecarts {
		ecarts = append(ecarts, ligne{"", x})
	}
	for _, x := range e.Controle.Notes {
		notes = append(notes, ligne{"", x})
	}
	for _, nom := range noms {
		t := e.Taches[nom]
		p.Taches = append(p.Taches, VueTache{Nom: nom, A: t.A, Ecarts: len(t.Ecarts), Erreur: t.Erreur})
		for _, x := range t.Ecarts {
			ecarts = append(ecarts, ligne{nom, x})
		}
		for _, x := range t.Notes {
			notes = append(notes, ligne{nom, x})
		}
	}
	var pre Rapport
	inv, err := loadInventory(ctx, cfg, d.Now(), &pre)
	p.Erreurs = append(p.Erreurs, pre.Ecarts...)
	if err != nil {
		return p, err
	}
	team, err := teamMap(ctx, d.Coolify)
	if err != nil {
		p.Erreurs = append(p.Erreurs, err.Error()+" : mode et LOCK inconnus")
	}
	depots, err := lireDepots(cfg.State)
	if err != nil {
		p.Erreurs = append(p.Erreurs, err.Error())
	}
	p.DepotsA = depots.A
	pol, err := policy.Load(filepath.Join(cfg.Etc, "policy"))
	if err != nil {
		p.Erreurs = append(p.Erreurs, fmt.Sprintf("policy : %v : dépôts non analysés", err))
	}
	pl, err := lint.CRSParanoia(filepath.Join(cfg.Etc, "crs", "rules"))
	if err != nil {
		p.Erreurs = append(p.Erreurs, fmt.Sprintf("règles CRS : %v : PL des exclusions non vérifié", err))
	}
	var trafic map[string]Chiffres
	if d.Trafic != nil {
		if trafic, err = d.Trafic.Trafic24h(ctx); err != nil {
			p.Erreurs = append(p.Erreurs, "trafic sur 24 h : "+err.Error())
		}
	}
	cc := contexteChecklist{team: team, audite: !e.Taches[tacheAudit].A.IsZero(), provision: cfg.Provision != nil}
	for _, l := range append(append([]ligne{}, ecarts...), notes...) {
		cc.lignes = append(cc.lignes, l.txt)
	}
	var txts []string
	for _, l := range ecarts {
		txts = append(txts, l.txt)
	}
	p.VMs = lignesVM(inv, cfg.Stages, cfg.Provision, txts, resolveurBase(ctx, d.Provision, team))
	pris := map[int]bool{}
	for _, a := range appsDesStages(inv, cfg) {
		v := VueApp{Nom: a.Name, Stage: a.Stage, Plateforme: a.Platform, Repo: a.Repo, Branche: a.Branch, Dossier: a.WafDir, Hosts: a.Hosts, Live: a.Live}
		mode(&v, a, team, d.Now())
		for _, vm := range inv.VMs {
			if vm.Stage == a.Stage {
				vv := vueVM(a, vm)
				if c, ok := trafic[vv.Ressource]; ok {
					vv.Trafic = &c
				}
				if cfg.Ecritures {
					q := url.Values{"app": {a.Name}, "vm": {vm.Name}}.Encode()
					vv.Provision, vv.Deployer = "provision?"+q, "deployer?"+q
				}
				v.VMs = append(v.VMs, vv)
			}
		}
		v.Ecarts = siennes(a, ecarts, pris)
		v.Notes = siennes(a, notes, map[int]bool{})
		v.DNS = vuesDNS(a, dnsAPoser(inv, a.Stage), v.Ecarts, cc.audite)
		if dep, ok := depots.Depots[a.Name]; ok {
			v.Depot = resume(dep, pol, pl)
		}
		v.Checklist = checklist(a, v, cc)
		p.Apps = append(p.Apps, v)
	}
	for i, x := range ecarts {
		if !pris[i] {
			p.Autres = append(p.Autres, x.String())
		}
	}
	return p, nil
}

func mode(v *VueApp, a inventory.App, team map[string]coolify.SharedEnv, now time.Time) {
	if team == nil {
		v.Mode, v.Lock = "inconnu", "inconnu"
		return
	}
	v.Lock = "non posée"
	if verrouillee(a, team) {
		v.Lock = "posée"
	}
	in := &render.Input{Now: now}
	for _, x := range []struct {
		cle string
		dst *time.Time
	}{{"FORCE_DETECTION_", &in.ForceUntil}, {"DETECTION_UNTIL_", &in.DetectionUntil}} {
		s := teamValue(team, x.cle+a.EnvSuffix())
		switch {
		case !s.exists || (s.readable && strings.TrimSpace(s.value) == ""):
		case !s.readable:
			v.Mode = "illisible (" + x.cle + a.EnvSuffix() + ")"
			return
		default:
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(s.value))
			if err != nil {
				v.Mode = "invalide (" + x.cle + a.EnvSuffix() + ")"
				return
			}
			*x.dst = t
		}
	}
	v.Mode, v.Echeance = render.Mode(in)
}

type ligne struct{ src, txt string }

func (l ligne) String() string {
	if l.src == "" {
		return l.txt
	}
	return l.src + " : " + l.txt
}

// siennes : les lignes qui commencent par « <app> : », « <repo> : » ou
// « <repo>/ », la forme des écarts du contrôle, des tâches et de ghaudit.
func siennes(a inventory.App, lignes []ligne, pris map[int]bool) []string {
	pfx := []string{a.Name + " : "}
	if a.Repo != "" {
		pfx = append(pfx, a.Repo+" : ", a.Repo+"/")
	}
	var out []string
	for i, l := range lignes {
		for _, p := range pfx {
			if strings.HasPrefix(l.txt, p) {
				out = append(out, l.String())
				pris[i] = true
				break
			}
		}
	}
	return out
}

func resume(dep ghaudit.Depot, pol *policy.Policy, pl map[int]int) *VueDepot {
	v := &VueDepot{Commit: dep.Commit, PR: dep.PR, Erreurs: dep.Erreurs}
	if pol == nil || dep.Fichiers == nil {
		return v
	}
	fsys := fstest.MapFS{}
	for nom, b := range dep.Fichiers {
		fsys[nom] = &fstest.MapFile{Data: b, Mode: 0o644}
	}
	res := lint.TenantFS(fsys, pol, pl)
	for _, f := range res.Findings {
		v.Lint = append(v.Lint, f.String())
	}
	v.BlockingPL, v.DetectionPL, v.Seuil = res.BlockingPL, res.DetectionPL, res.Threshold
	if b, ok := dep.Fichiers["waf.yaml"]; ok {
		c, err := tenant.Parse(b, pol.Formes.RateLimit.PlafondMaxParSeconde)
		if err != nil {
			v.Lint = append(v.Lint, err.Error())
		}
		if c != nil {
			v.Defaut, v.Zones = c.RateLimits.Default, c.RateLimits.Zones
		}
	} else {
		v.Defaut = tenant.Default{Events: 40, Window: "1s"}
	}
	for _, nom := range []string{"coraza/before.conf", "coraza/after.conf"} {
		b, ok := dep.Fichiers[nom]
		if !ok {
			continue
		}
		ins, _ := seclang.Split(nom, b)
		for _, in := range ins {
			v.Exclusions = append(v.Exclusions, Exclusion{Fichier: in.File, Ligne: in.Line, Directive: in.Directive, Opts: in.Opts, Raison: in.Reason})
		}
	}
	return v
}

func RenderStatut(w io.Writer, p Page) error {
	return statutTmpl.Execute(w, p)
}

// statutMu couvre la lecture et l'écriture : sans lui, une régénération commencée
// avant une écriture remplacerait un relevé plus récent.
var statutMu sync.Mutex

// ecrireStatut régénère index.html et wafs.json dans le dossier d'état.
func ecrireStatut(ctx context.Context, cfg Config, d Deps, e Etat) error {
	statutMu.Lock()
	defer statutMu.Unlock()
	return genererStatut(ctx, cfg, d, e)
}

// refreshStatut régénère les mêmes fichiers depuis le dernier état écrit par la boucle.
// Avant le premier contrôle, le relevé n'aurait pas de date et serait refusé à la lecture.
func refreshStatut(ctx context.Context, cfg Config, d Deps) error {
	statutMu.Lock()
	defer statutMu.Unlock()
	e, err := LireEtat(cfg.State)
	if err != nil || e.Controle.A.IsZero() {
		return err
	}
	return genererStatut(ctx, cfg, d, e)
}

func genererStatut(ctx context.Context, cfg Config, d Deps, e Etat) error {
	p, err := Statut(ctx, cfg, d, e)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := RenderStatut(&b, p); err != nil {
		return err
	}
	j, err := json.Marshal(releve(p))
	if err != nil {
		return err
	}
	return errors.Join(
		writeAtomic(filepath.Join(cfg.State, indexFile), b.Bytes(), 0o600),
		writeAtomic(filepath.Join(cfg.State, wafsFile), j, 0o600),
	)
}
