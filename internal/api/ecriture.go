package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"unicode/utf8"

	"github.com/incubateur-ademe/waf-base/internal/attribution"
	"github.com/incubateur-ademe/waf-base/internal/operation"
)

const maxBody = 16 << 10

var uuid = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type Operations interface {
	Plan(context.Context, operation.Caller, operation.Request) (operation.Plan, error)
	Start(ctx context.Context, c operation.Caller, planID string, confirmation *string) (operation.Operation, error)
	Get(c operation.Caller, id string) (operation.Operation, error)
}

// AppCheck est l'entrée d'une app que l'appelant voudrait ajouter à l'inventaire.
type AppCheck struct {
	App      string   `json:"app"`
	Stage    string   `json:"stage"`
	Repo     string   `json:"repo"`
	Branch   string   `json:"branch"`
	Platform string   `json:"platform"`
	Hosts    []string `json:"hosts"`

	Canonical  string   `json:"canonical"`
	Edge       string   `json:"edge"`
	EdgeZones  []string `json:"edge_zones"`
	HostHeader string   `json:"host_header"`
}

// AppCheckResult ne porte la suite de l'ajout (inventory_url et après) que si
// l'entrée est valide.
type AppCheckResult struct {
	Valid    bool     `json:"valid"`
	Messages []string `json:"messages"`
	Block    *string  `json:"block"`

	InventoryURL string           `json:"inventory_url,omitempty"`
	EnvSuffix    string           `json:"env_suffix,omitempty"`
	Files        []AppCheckFile   `json:"files,omitempty"`
	VMs          []AppCheckVM     `json:"vms,omitempty"`
	DNS          []AppCheckRecord `json:"dns,omitempty"`
	NextSteps    []string         `json:"next_steps,omitempty"`
	Changelog    []AppCheckEntry  `json:"changelog,omitempty"`
}

type AppCheckFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type AppCheckVM struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	Resource string `json:"resource"`
}

type AppCheckRecord struct {
	Host       string `json:"host"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	Cloudflare string `json:"cloudflare"`
}

type AppCheckEntry struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

// writable refuse une écriture quand ce waf-ops n'a pas de jeton d'écriture.
func (h *Handler) writable(next func(http.ResponseWriter, *http.Request, moi)) func(http.ResponseWriter, *http.Request, moi) {
	return func(w http.ResponseWriter, r *http.Request, m moi) {
		if h.Operations == nil {
			h.refuser(w, r, http.StatusBadGateway, "upstream_unavailable", "Écriture indisponible", "Ce waf-ops n'a pas d'accès en écriture à Coolify.")
			return
		}
		next(w, r, m)
	}
}

// StartupsOf rend les startups auxquelles la table d'attribution rattache une app.
func (h *Handler) StartupsOf(ctx context.Context, app string) ([]string, error) {
	x, err := h.rattacher(ctx)
	if err != nil {
		return nil, err
	}
	names, _ := x.table.Attribuer(app, x.startups)
	return names, nil
}

func (h *Handler) checkApp(w http.ResponseWriter, r *http.Request, _ moi) {
	var b AppCheck
	if !h.decode(w, r, maxBody, &b) {
		return
	}
	var missing []champ
	for _, f := range []struct{ name, value string }{{"app", b.App}, {"stage", b.Stage}, {"repo", b.Repo}, {"branch", b.Branch}} {
		if f.value == "" {
			missing = append(missing, champ{f.name, "Ce champ est obligatoire."})
		}
	}
	if len(b.Hosts) == 0 {
		missing = append(missing, champ{"hosts", "Un hôte au moins est attendu."})
	}
	if len(missing) > 0 {
		h.invalide(w, r, missing...)
		return
	}
	res, err := h.CheckApp(r.Context(), b)
	if err != nil {
		h.panne(w, r, "inventaire", err)
		return
	}
	h.ecrire(w, http.StatusOK, "application/json", res)
}

func (h *Handler) createPlan(w http.ResponseWriter, r *http.Request, m moi) {
	var b struct {
		Action  string          `json:"action"`
		Startup json.RawMessage `json:"startup"`
		Target  string          `json:"target"`
		Params  json.RawMessage `json:"params"`
	}
	if !h.decode(w, r, maxBody, &b) {
		return
	}
	startup, ok := nullableString(b.Startup)
	switch {
	case b.Action == "":
		h.invalide(w, r, champ{"action", "L'action est obligatoire."})
	case !ok || (startup != nil && !attribution.NomValide(*startup)):
		h.invalide(w, r, champ{"startup", "Un nom de startup ou null est attendu."})
	case b.Target == "" || utf8.RuneCountInString(b.Target) > 128:
		h.invalide(w, r, champ{"target", "La cible fait entre 1 et 128 caractères."})
	default:
		p, err := h.Operations.Plan(r.Context(), caller(m), operation.Request{Action: b.Action, Startup: startup, Target: b.Target, Params: b.Params})
		if err != nil {
			h.refuse(w, r, err)
			return
		}
		h.ecrire(w, http.StatusOK, "application/json", p)
	}
}

func (h *Handler) createOperation(w http.ResponseWriter, r *http.Request, m moi) {
	var b struct {
		PlanID       string          `json:"plan_id"`
		Confirmation json.RawMessage `json:"confirmation"`
	}
	if !h.decode(w, r, maxBody, &b) {
		return
	}
	confirmation, ok := nullableString(b.Confirmation)
	switch {
	case !uuid.MatchString(b.PlanID):
		h.invalide(w, r, champ{"plan_id", "Identifiant de plan invalide."})
	case !ok || (confirmation != nil && utf8.RuneCountInString(*confirmation) > 256):
		h.invalide(w, r, champ{"confirmation", "Un texte de 256 caractères au plus ou null est attendu."})
	default:
		op, err := h.Operations.Start(r.Context(), caller(m), b.PlanID, confirmation)
		if err != nil {
			h.refuse(w, r, err)
			return
		}
		w.Header().Set("Location", "/v1/operations/"+op.ID)
		h.ecrire(w, http.StatusAccepted, "application/json", op)
	}
}

func (h *Handler) readOperation(w http.ResponseWriter, r *http.Request, m moi) {
	op, err := h.Operations.Get(caller(m), r.PathValue("id"))
	if err != nil {
		h.refuse(w, r, err)
		return
	}
	h.ecrire(w, http.StatusOK, "application/json", op)
}

func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, err error) {
	var e *operation.Error
	if !errors.As(err, &e) {
		h.Log.Error("erreur inattendue", "err", err)
		h.refuser(w, r, http.StatusInternalServerError, "internal", "Erreur interne", "")
		return
	}
	p := probleme{Title: e.Title, Status: e.Status, Detail: e.Detail, Code: e.Code, OperationID: e.OperationID}
	for _, f := range e.Fields {
		p.Fields = append(p.Fields, champ{f.Name, f.Message})
	}
	h.repondreProbleme(w, r, p)
}

func (h *Handler) decode(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		h.invalide(w, r, champ{"Content-Type", "application/json est attendu."})
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		h.invalide(w, r, champ{"body", "Le corps JSON est invalide ou contient un champ inconnu."})
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		h.invalide(w, r, champ{"body", "Un seul objet JSON est attendu."})
		return false
	}
	return true
}

// nullableString distingue null, accepté, d'un champ absent, refusé.
func nullableString(raw json.RawMessage) (*string, bool) {
	var s *string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return nil, false
	}
	return s, true
}

func caller(m moi) operation.Caller {
	return operation.Caller{User: m.User, Role: m.Role}
}
