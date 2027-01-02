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
	Fleet     *Fleet    `json:"fleet,omitempty"`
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
	RateLimits        *RateLimits `json:"rate_limits,omitempty"`
	DNS               []DNSRecord `json:"dns,omitempty"`
	Instances         []Instance  `json:"instances"`
	Gaps              []string    `json:"gaps"`
	Details           *Details    `json:"details,omitempty"`
}

type RateLimits struct {
	Default RateLimit  `json:"default"`
	Zones   []RateZone `json:"zones,omitempty"`
}

type RateLimit struct {
	Events int    `json:"events"`
	Window string `json:"window"`
}

type RateZone struct {
	Name    string   `json:"name"`
	Paths   []string `json:"paths"`
	Methods []string `json:"methods,omitempty"`
	Events  int      `json:"events"`
	Window  string   `json:"window"`
	Reason  string   `json:"reason"`
}

type DNSRecord struct {
	Host       string `json:"host"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	Cloudflare string `json:"cloudflare"`
	State      string `json:"state"`
	Valid      bool   `json:"valid"`
}

// Details cite des adresses et des ressources internes : réservé à secops.
type Details struct {
	Platform  string           `json:"platform"`
	ModeUntil time.Time        `json:"mode_until,omitzero"`
	Lock      string           `json:"lock"`
	Checklist []Check          `json:"checklist,omitempty"`
	Instances []InstanceDetail `json:"instances,omitempty"`
	Repo      *Repo            `json:"repo,omitempty"`
	Notes     []string         `json:"notes,omitempty"`
}

type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type InstanceDetail struct {
	VM          string   `json:"vm"`
	IP          string   `json:"ip"`
	Resource    string   `json:"resource"`
	LogsURL     string   `json:"logs_url,omitempty"`
	RefusalsURL string   `json:"refusals_url,omitempty"`
	GraphsURL   string   `json:"graphs_url,omitempty"`
	Traffic     *Traffic `json:"traffic_24h,omitempty"`
}

type Traffic struct {
	Requests  int `json:"requests"`
	Status403 int `json:"status_403"`
	Status429 int `json:"status_429"`
	Status5xx int `json:"status_5xx"`
}

type Repo struct {
	Name        string       `json:"name"`
	Branch      string       `json:"branch"`
	Folder      string       `json:"folder"`
	Commit      string       `json:"commit,omitempty"`
	PullRequest *PullRequest `json:"pull_request,omitempty"`
	Lint        []string     `json:"lint,omitempty"`
	Errors      []string     `json:"errors,omitempty"`
}

type PullRequest struct {
	Number      int       `json:"number,omitempty"`
	URL         string    `json:"url,omitempty"`
	Title       string    `json:"title"`
	Author      string    `json:"author"`
	CommittedAt time.Time `json:"committed_at,omitzero"`
}

// Fleet décrit les VM et le contrôle lui-même : réservé à secops.
type Fleet struct {
	Stages      []string  `json:"stages"`
	ReposReadAt time.Time `json:"repos_read_at,omitzero"`
	Tasks       []Task    `json:"tasks"`
	VMs         []VM      `json:"vms"`
	OtherGaps   []string  `json:"other_gaps"`
	Errors      []string  `json:"errors"`
}

type Task struct {
	Name      string    `json:"name"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	Gaps      int       `json:"gaps"`
	Error     string    `json:"error,omitempty"`
}

type VM struct {
	Name         string   `json:"name"`
	Stage        string   `json:"stage"`
	IP           string   `json:"ip"`
	Base         string   `json:"base"`
	LoadBalancer string   `json:"load_balancer,omitempty"`
	Resources    int      `json:"resources"`
	Gaps         []string `json:"gaps"`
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
		if m.Role != RoleSecops {
			a.Details = nil
		}
		items = append(items, a)
	}
	slices.SortStableFunc(items, func(a, b Waf) int { return strings.Compare(a.App, b.App) })
	reponse := Releve{CheckedAt: releve.CheckedAt.UTC(), Items: items}
	if m.Role == RoleSecops {
		reponse.Fleet = releve.Fleet
	}
	h.ecrire(w, http.StatusOK, "application/json", reponse)
}
