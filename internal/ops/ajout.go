package ops

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/incubateur-ademe/waf-base/internal/inventory"
	"github.com/incubateur-ademe/waf-base/internal/policy"
	"github.com/incubateur-ademe/waf-base/internal/render"
)

const (
	ajoutCSP          = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	editInventaire    = "https://github.com/incubateur-ademe/waf-base/edit/main/inventaire.yaml"
	maxChampAjout     = 2000
	hostHeaderAmont   = "upstream"
	hostHeaderVisitor = "visitor"
)

//go:embed kit/*
var kitFS embed.FS

// Fichiers du kit, par chemin dans le dépôt de l'app.
var kit = []struct{ Chemin, Fichier string }{
	{"waf/Dockerfile", "Dockerfile"},
	{"waf/README.md", "README.md"},
	{"waf/waf.yaml", "waf.yaml"},
	{"waf/coraza/config.conf", "config.conf"},
	{"waf/coraza/before.conf", "before.conf"},
	{"waf/coraza/after.conf", "after.conf"},
	{".github/workflows/waf-lint.yml", "waf-lint.yml"},
}

//go:embed ajout.html
var ajoutHTML string

var ajoutTmpl = template.Must(template.New("ajout").Parse(ajoutHTML))

// Demande : le formulaire d'ajout, tel que saisi.
type Demande struct {
	Nom, Repo, Branch, Plateforme, Stage, Hosts, Canonical, Edge, EdgeZones, HostHeader string
}

type FichierKit struct{ Chemin, Contenu string }

type VueAjout struct {
	D              Demande
	Plateformes    []string
	Erreurs        []string
	Pret           bool
	Bloc           string
	EditInventaire string
	Fichiers       []FichierKit
	VMs            []VueVM
	DNS            []VueDNS
	Suffixe        string
	Edge           string
	Changelog      []EntreeChangelog
}

// EntreeChangelog : la ligne à poser sous « Non appliqué » du CHANGELOG de la
// VM dans le repo infra, un sous-projet scaleway/waf-<vm> par VM.
type EntreeChangelog struct {
	Fichier, Texte string
}

func entreeChangelog(a inventory.App, vm VueVM) EntreeChangelog {
	hosts := make([]string, len(a.Hosts))
	for i, h := range a.Hosts {
		hosts[i] = "`" + h + "`"
	}
	t := fmt.Sprintf("- Ajout de l'app `%s` (stage `%s`, plateforme `%s`, dépôt `%s`, hosts %s) : entrée d'inventaire de `waf-base` en `live: false`, ressource `%s` à créer par `wafgen provision --app %s --apply` avec `WAF_OPS_VM=%s`. Restent `UPSTREAM_%s`, le DNS, `live: true` et `LOCK_%s`.",
		a.Name, a.Stage, a.Platform, a.Repo, strings.Join(hosts, ", "), vm.Ressource, a.Name, vm.Nom, a.EnvSuffix(), a.EnvSuffix())
	return EntreeChangelog{Fichier: "scaleway/waf-" + vm.Nom + "/CHANGELOG.md", Texte: t}
}

// L'ordre des champs est celui des apps de inventaire.yaml.
type entreeAjout struct {
	Repo       string   `yaml:"repo"`
	Branch     string   `yaml:"branch,omitempty"`
	Platform   string   `yaml:"platform"`
	Hosts      []string `yaml:"hosts,flow"`
	Canonical  string   `yaml:"canonical,omitempty"`
	Edge       string   `yaml:"edge,omitempty"`
	EdgeZones  []string `yaml:"edge_zones,flow,omitempty"`
	HostHeader string   `yaml:"host_header,omitempty"`
	CRSPlugins []string `yaml:"crs_plugins,flow"`
	Live       bool     `yaml:"live"`
	Stage      string   `yaml:"stage,omitempty"`
}

func liste(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// PreparerAjout valide la demande contre l'inventaire courant, en l'y
// insérant puis en relisant le tout avec inventory.Load, et rend ce qu'il faut
// poser. Elle n'écrit rien.
func PreparerAjout(raw []byte, platforms map[string]bool, d Demande) VueAjout {
	v := VueAjout{D: d, EditInventaire: editInventaire}
	for p := range platforms {
		v.Plateformes = append(v.Plateformes, p)
	}
	sort.Strings(v.Plateformes)
	if d.Nom == "" {
		return v
	}
	for _, c := range []string{d.Nom, d.Repo, d.Branch, d.Plateforme, d.Stage, d.Hosts, d.Canonical, d.Edge, d.EdgeZones, d.HostHeader} {
		if len(c) > maxChampAjout {
			v.Erreurs = append(v.Erreurs, fmt.Sprintf("champ de plus de %d caractères", maxChampAjout))
			return v
		}
	}
	e := entreeAjout{
		Repo: strings.TrimSpace(d.Repo), Branch: strings.TrimSpace(d.Branch), Platform: d.Plateforme, Hosts: liste(d.Hosts),
		Canonical: strings.ToLower(strings.TrimSpace(d.Canonical)), CRSPlugins: []string{},
	}
	switch d.Edge {
	case "", "aucun":
	case render.EdgeCloudflare, render.EdgeProxy:
		e.Edge = d.Edge
	default:
		v.Erreurs = append(v.Erreurs, "edge : aucun, cloudflare ou proxy")
	}
	if e.Edge == render.EdgeCloudflare {
		e.EdgeZones = liste(d.EdgeZones)
	} else if strings.TrimSpace(d.EdgeZones) != "" {
		v.Erreurs = append(v.Erreurs, "edge_zones : seulement pour edge cloudflare")
	}
	if d.HostHeader == hostHeaderAmont {
		e.HostHeader = hostHeaderAmont
	}
	switch d.Stage {
	case inventory.StageProd:
	case inventory.StagePreprod:
		e.Stage = inventory.StagePreprod
	default:
		v.Erreurs = append(v.Erreurs, "stage : prod ou preprod")
	}
	if len(v.Erreurs) > 0 {
		return v
	}
	nom := strings.TrimSpace(d.Nom)
	inv, bloc, err := inserer(raw, platforms, nom, e)
	if err != nil {
		v.Erreurs = append(v.Erreurs, err.Error())
		return v
	}
	var app inventory.App
	for _, a := range inv.Apps {
		if a.Name == nom {
			app = a
		}
	}
	v.Pret, v.Bloc, v.Suffixe, v.Edge = true, bloc, app.EnvSuffix(), app.Edge
	for _, vm := range inv.VMs {
		if vm.Stage == app.Stage {
			vv := vueVM(app, vm)
			v.VMs = append(v.VMs, vv)
			v.Changelog = append(v.Changelog, entreeChangelog(app, vv))
		}
	}
	v.DNS = vuesDNS(app, dnsAPoser(inv, app.Stage), nil, false)
	for _, k := range kit {
		b, _ := kitFS.ReadFile("kit/" + k.Fichier)
		v.Fichiers = append(v.Fichiers, FichierKit{Chemin: k.Chemin, Contenu: string(b)})
	}
	return v
}

// inserer ajoute l'app sous apps: dans l'arbre YAML de l'inventaire et relit
// le résultat : les règles sont celles de l'inventaire lui-même, hosts
// revendiqués ailleurs compris.
func inserer(raw []byte, platforms map[string]bool, nom string, e entreeAjout) (inventory.Inventory, string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return inventory.Inventory{}, "", errors.New("inventaire courant illisible")
	}
	var apps *yaml.Node
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "apps" {
			apps = root.Content[i+1]
		}
	}
	if apps == nil || apps.Kind != yaml.MappingNode {
		return inventory.Inventory{}, "", errors.New("inventaire courant sans apps")
	}
	for i := 0; i < len(apps.Content); i += 2 {
		if apps.Content[i].Value == nom {
			return inventory.Inventory{}, "", fmt.Errorf("app %s déjà dans l'inventaire", nom)
		}
	}
	var val yaml.Node
	if err := val.Encode(e); err != nil {
		return inventory.Inventory{}, "", err
	}
	apps.Content = append(apps.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: nom}, &val)
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return inventory.Inventory{}, "", err
	}
	inv, err := inventory.Load(b.Bytes(), platforms)
	if err != nil {
		return inventory.Inventory{}, "", err
	}
	var bloc bytes.Buffer
	enc = yaml.NewEncoder(&bloc)
	enc.SetIndent(2)
	if err := enc.Encode(map[string]entreeAjout{nom: e}); err != nil {
		return inventory.Inventory{}, "", err
	}
	lignes := strings.Split(strings.TrimRight(bloc.String(), "\n"), "\n")
	for i := range lignes {
		lignes[i] = "  " + lignes[i]
	}
	return inv, strings.Join(lignes, "\n") + "\n", nil
}

// SourceAjout rend l'inventaire courant et les plateformes admises.
type SourceAjout func(ctx context.Context) ([]byte, map[string]bool, error)

// SourceConfig lit l'inventaire comme la boucle, avec repli sur son cache.
func SourceConfig(cfg Config) SourceAjout { return source(cfg, true) }

// SourceStricte lit l'inventaire sans repli : une écriture ne part pas d'un
// cache périmé.
func SourceStricte(cfg Config) SourceAjout { return source(cfg, false) }

func source(cfg Config, cache bool) SourceAjout {
	return func(ctx context.Context) ([]byte, map[string]bool, error) {
		pol, err := policy.Load(filepath.Join(cfg.Etc, "policy"))
		if err != nil {
			return nil, nil, fmt.Errorf("policy : %v", err)
		}
		platforms := map[string]bool{}
		for k := range pol.Origines {
			platforms[k] = true
		}
		b, err := inventory.Read(ctx, cfg.Inventaire)
		if err != nil && !cache {
			return nil, nil, fmt.Errorf("inventaire illisible : %v", err)
		}
		if err != nil {
			if b, err = os.ReadFile(filepath.Join(cfg.State, inventoryCache)); err != nil {
				return nil, nil, errors.New("inventaire illisible et sans cache")
			}
		}
		return b, platforms, nil
	}
}

// HandlerAjout sert le formulaire d'ajout en GET. Il ne fait que lire.
func HandlerAjout(src SourceAjout) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", ajoutCSP)
		h.Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "méthode non permise", http.StatusMethodNotAllowed)
			return
		}
		raw, platforms, err := src(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		q := r.URL.Query()
		d := Demande{
			Nom: q.Get("nom"), Repo: q.Get("repo"), Plateforme: q.Get("plateforme"), Stage: q.Get("stage"),
			Hosts: q.Get("hosts"), Canonical: q.Get("canonical"), Edge: q.Get("edge"), EdgeZones: q.Get("edge_zones"),
			HostHeader: q.Get("host_header"),
		}
		var b bytes.Buffer
		if err := ajoutTmpl.Execute(&b, PreparerAjout(raw, platforms, d)); err != nil {
			http.Error(w, "page non rendue", http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(b.Bytes())
		}
	})
}
