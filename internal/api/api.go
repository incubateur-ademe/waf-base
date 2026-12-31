// Package api sert à console-ops les droits de l'appelant, l'état des
// WAF, et les écritures réservées à secops.
package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/incubateur-ademe/waf-base/internal/attribution"
	"github.com/incubateur-ademe/waf-base/internal/identite"
)

type Identite interface {
	Lire(ctx context.Context, r *http.Request) (identite.Identite, error)
	Refresh(ctx context.Context, r *http.Request) (identite.Identite, error)
}

type Handler struct {
	Identite Identite
	Alias    Source[attribution.Table]
	Startups Source[[]string]
	Wafs     func() (Releve, error)
	Log      *slog.Logger

	// Operations est nil quand ce waf-ops n'a pas de jeton d'écriture.
	Operations Operations
	CheckApp   func(context.Context, AppCheck) (AppCheckResult, error)
}

type moi struct {
	User     string   `json:"user"`
	Role     string   `json:"role"`
	Startups []string `json:"startups"`
}

type probleme struct {
	Title       string  `json:"title"`
	Status      int     `json:"status"`
	Detail      string  `json:"detail,omitempty"`
	Code        string  `json:"code"`
	RequestID   string  `json:"request_id,omitempty"`
	OperationID string  `json:"operation_id,omitempty"`
	Fields      []champ `json:"fields,omitempty"`
}

type cleRequete struct{}

var idRequete = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/me", h.avecIdentite(h.me))
	mux.HandleFunc("GET /v1/wafs", h.reserve([]string{RoleSecops, RoleTeam}, h.wafs))
	mux.HandleFunc("POST /v1/checks/waf-app", h.reserve([]string{RoleSecops}, h.checkApp))
	mux.HandleFunc("POST /v1/plans", h.withIdentity(h.Identite.Refresh, h.writable(h.createPlan)))
	mux.HandleFunc("POST /v1/operations", h.withIdentity(h.Identite.Refresh, h.writable(h.createOperation)))
	mux.HandleFunc("GET /v1/operations/{id}", h.avecIdentite(h.writable(h.readOperation)))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h.introuvable(w, r)
	})
	return entetes(mux)
}

func entetes(suite http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !idRequete.MatchString(id) {
			id = rand.Text()
		}
		w.Header().Set("X-Request-ID", id)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		suite.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), cleRequete{}, id)))
	})
}

func (h *Handler) avecIdentite(suite func(http.ResponseWriter, *http.Request, moi)) http.HandlerFunc {
	return h.withIdentity(h.Identite.Lire, suite)
}

func (h *Handler) withIdentity(read func(context.Context, *http.Request) (identite.Identite, error), suite func(http.ResponseWriter, *http.Request, moi)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := read(r.Context(), r)
		// Un membre de l'organisation a toujours au moins un groupe. Leur
		// absence vient d'un réglage d'oauth2-proxy, pas de la personne.
		if err == nil && len(id.Groupes) == 0 {
			err = errors.New("oauth2-proxy : X-Auth-Request-Groups absent")
		}
		switch {
		case errors.Is(err, identite.ErrNonConnecte):
			h.refuser(w, r, http.StatusUnauthorized, "not_connected", "Session absente ou expirée", "Reconnectez-vous.")
			return
		case err != nil:
			h.Log.Error("identité", "err", err, "request_id", r.Context().Value(cleRequete{}))
			h.refuser(w, r, http.StatusBadGateway, "identity_unavailable", "Vérification de session impossible", "Réessayez dans une minute.")
			return
		}
		role, startups := droits(id.Groupes)
		suite(w, r, moi{User: id.User, Role: role, Startups: startups})
	}
}

func (h *Handler) me(w http.ResponseWriter, _ *http.Request, m moi) {
	h.ecrire(w, http.StatusOK, "application/json", m)
}

func (h *Handler) refuser(w http.ResponseWriter, r *http.Request, statut int, code, titre, detail string) {
	h.repondreProbleme(w, r, probleme{Title: titre, Status: statut, Detail: detail, Code: code})
}

func (h *Handler) repondreProbleme(w http.ResponseWriter, r *http.Request, p probleme) {
	p.RequestID, _ = r.Context().Value(cleRequete{}).(string)
	h.ecrire(w, p.Status, "application/problem+json", p)
}

func (h *Handler) ecrire(w http.ResponseWriter, statut int, format string, v any) {
	w.Header().Set("Content-Type", format)
	w.WriteHeader(statut)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		h.Log.Warn("réponse interrompue", "err", err)
	}
}
