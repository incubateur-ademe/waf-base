package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

type Releve struct {
	CheckedAt time.Time `json:"checked_at"`
	Items     []Waf     `json:"items"`
}

type Waf struct {
	App               string      `json:"app"`
	Startup           *string     `json:"startup"`
	Stage             string      `json:"stage"`
	Hosts             []string    `json:"hosts"`
	Live              bool        `json:"live"`
	Mode              string      `json:"mode"`
	ParanoiaBlocking  int         `json:"paranoia_blocking,omitempty"`
	ParanoiaDetection int         `json:"paranoia_detection,omitempty"`
	Threshold         int         `json:"threshold,omitempty"`
	Exclusions        []Exclusion `json:"exclusions,omitempty"`
	Instances         []Instance  `json:"instances"`
	Gaps              []string    `json:"gaps"`
}

type Exclusion struct {
	Directive string `json:"directive"`
	Reason    string `json:"reason"`
}

type Instance struct {
	VM     string `json:"vm"`
	Served string `json:"served"`
}

// LireReleve lit le relevé que la boucle de contrôle écrit à chaque passage.
func LireReleve(chemin string) (Releve, error) {
	b, err := os.ReadFile(chemin)
	if err != nil {
		return Releve{}, err
	}
	var r Releve
	if err := json.Unmarshal(b, &r); err != nil {
		return Releve{}, fmt.Errorf("%s : %w", chemin, err)
	}
	if r.CheckedAt.IsZero() {
		return Releve{}, fmt.Errorf("%s : date du contrôle absente", chemin)
	}
	return r, nil
}

func (h *Handler) wafs(w http.ResponseWriter, r *http.Request, m moi) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		h.invalide(w, r, champ{"startup", "Paramètre illisible."})
		return
	}
	v, x, ok := h.lireVue(w, r, m, q)
	if !ok {
		return
	}
	releve, err := h.Wafs()
	if err != nil {
		h.panne(w, r, "relevé des WAF", err)
		return
	}
	items := []Waf{}
	for _, a := range releve.Items {
		noms, _ := x.table.Attribuer(a.App, x.startups)
		startup, visible := v.startup(noms)
		if !visible {
			continue
		}
		a.Startup = startup
		items = append(items, a)
	}
	slices.SortStableFunc(items, func(a, b Waf) int { return strings.Compare(a.App, b.App) })
	h.ecrire(w, http.StatusOK, "application/json", Releve{CheckedAt: releve.CheckedAt.UTC(), Items: items})
}
