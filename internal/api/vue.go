package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"

	"github.com/incubateur-ademe/waf-base/internal/attribution"
)

type Source[T any] interface {
	Obtenir(ctx context.Context) (T, error)
}

type champ struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

func (h *Handler) invalide(w http.ResponseWriter, r *http.Request, champs ...champ) {
	h.repondreProbleme(w, r, probleme{Title: "Paramètres invalides", Status: http.StatusUnprocessableEntity, Code: "invalid_params", Fields: champs})
}

func (h *Handler) introuvable(w http.ResponseWriter, r *http.Request) {
	h.refuser(w, r, http.StatusNotFound, "not_found", "Ressource introuvable", "")
}

func (h *Handler) panne(w http.ResponseWriter, r *http.Request, quoi string, err error) {
	h.Log.Error(quoi, "err", err, "request_id", r.Context().Value(cleRequete{}))
	h.refuser(w, r, http.StatusBadGateway, "upstream_unavailable", "Lecture impossible", "Réessayez dans une minute.")
}

func (h *Handler) reserve(roles []string, suite func(http.ResponseWriter, *http.Request, moi)) http.HandlerFunc {
	return h.avecIdentite(func(w http.ResponseWriter, r *http.Request, m moi) {
		if !slices.Contains(roles, m.Role) {
			h.refuser(w, r, http.StatusForbidden, "forbidden", "Accès refusé", "")
			return
		}
		suite(w, r, m)
	})
}

type rattachement struct {
	table    attribution.Table
	startups []string
}

func (h *Handler) rattacher(ctx context.Context) (rattachement, error) {
	var x rattachement
	var errTable, errStartups error
	var fin sync.WaitGroup
	fin.Go(func() { x.table, errTable = h.Alias.Obtenir(ctx) })
	fin.Go(func() { x.startups, errStartups = h.Startups.Obtenir(ctx) })
	fin.Wait()
	return x, errors.Join(errTable, errStartups)
}

// vue dit ce que l'appelant peut lire. filtre est la startup demandée, vide si
// l'appelant n'en demande aucune.
type vue struct {
	moi    moi
	filtre string
}

// startup rend la startup à afficher pour une ressource, et false si la
// ressource est hors de la vue. Une ressource peut avoir plusieurs startups.
func (v vue) startup(noms []string) (*string, bool) {
	for _, n := range noms {
		if v.filtre != "" && n != v.filtre {
			continue
		}
		if v.moi.Role == RoleSecops || slices.Contains(v.moi.Startups, n) {
			return &n, true
		}
	}
	return nil, v.filtre == "" && v.moi.Role == RoleSecops && len(noms) == 0
}

// lireVue répond elle-même en cas d'erreur et rend alors false.
func (h *Handler) lireVue(w http.ResponseWriter, r *http.Request, m moi, q url.Values) (vue, rattachement, bool) {
	v := vue{moi: m, filtre: q.Get("startup")}
	if q.Has("startup") {
		if !attribution.NomValide(v.filtre) {
			h.invalide(w, r, champ{"startup", "Donnez un nom en minuscules, chiffres et tirets, 63 caractères au plus."})
			return v, rattachement{}, false
		}
		if m.Role == RoleTeam && !slices.Contains(m.Startups, v.filtre) {
			h.introuvable(w, r)
			return v, rattachement{}, false
		}
	}
	x, err := h.rattacher(r.Context())
	if err != nil {
		h.panne(w, r, "attribution", err)
		return v, x, false
	}
	if v.filtre != "" && m.Role == RoleSecops && !slices.Contains(x.startups, v.filtre) {
		h.introuvable(w, r)
		return v, x, false
	}
	return v, x, true
}
