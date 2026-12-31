// Package identite vérifie l'opérateur auprès d'oauth2-proxy à partir de son
// cookie de session, au lieu de croire un en-tête que tout voisin réseau peut
// poser.
package identite

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	ErrNonConnecte = errors.New("session absente ou expirée")
	operateur      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,99}$`)
)

// Identite est ce qu'oauth2-proxy atteste. Groupes vaut nil si la réponse ne
// porte pas X-Auth-Request-Groups.
type Identite struct {
	User    string
	Groupes []string
}

type entree struct {
	id    Identite
	expir time.Time
}

type Verificateur struct {
	URL        string
	Cookie     string
	HTTP       *http.Client
	Duree      time.Duration
	Maintenant func() time.Time

	mu    sync.Mutex
	cache map[[32]byte]entree
}

const tailleCache = 256

// cookies garde le cookie de session et ses morceaux _0, _1… dans l'ordre reçu.
func (v *Verificateur) cookies(r *http.Request) string {
	var garde []string
	for _, c := range r.Cookies() {
		if c.Name == v.Cookie || (strings.HasPrefix(c.Name, v.Cookie+"_") && estNombre(c.Name[len(v.Cookie)+1:])) {
			garde = append(garde, c.Name+"="+c.Value)
		}
	}
	return strings.Join(garde, "; ")
}

func estNombre(s string) bool {
	if s == "" || len(s) > 2 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (v *Verificateur) Operateur(ctx context.Context, r *http.Request) (string, error) {
	id, err := v.Lire(ctx, r)
	return id.User, err
}

func (v *Verificateur) Lire(ctx context.Context, r *http.Request) (Identite, error) {
	c := v.cookies(r)
	if c == "" {
		return Identite{}, ErrNonConnecte
	}
	cle := sha256.Sum256([]byte(c))
	now := v.Maintenant()
	v.mu.Lock()
	if e, ok := v.cache[cle]; ok && now.Before(e.expir) {
		v.mu.Unlock()
		return e.id, nil
	}
	v.mu.Unlock()
	return v.Refresh(ctx, r)
}

// Refresh interroge oauth2-proxy sans passer par le cache : une écriture ne
// s'appuie pas sur des droits retirés depuis une minute.
func (v *Verificateur) Refresh(ctx context.Context, r *http.Request) (Identite, error) {
	c := v.cookies(r)
	if c == "" {
		return Identite{}, ErrNonConnecte
	}
	cle := sha256.Sum256([]byte(c))
	now := v.Maintenant()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.URL, nil)
	if err != nil {
		return Identite{}, err
	}
	req.Header.Set("Cookie", c)
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return Identite{}, fmt.Errorf("oauth2-proxy injoignable : %w", err)
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		v.mu.Lock()
		delete(v.cache, cle)
		v.mu.Unlock()
		return Identite{}, ErrNonConnecte
	case resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK:
		return Identite{}, fmt.Errorf("oauth2-proxy : statut %d", resp.StatusCode)
	}
	user := resp.Header.Get("X-Auth-Request-User")
	if !operateur.MatchString(user) {
		return Identite{}, fmt.Errorf("oauth2-proxy : identité invalide")
	}

	id := Identite{User: user, Groupes: groupes(resp.Header.Values("X-Auth-Request-Groups"))}

	v.mu.Lock()
	if v.cache == nil || len(v.cache) >= tailleCache {
		v.cache = map[[32]byte]entree{}
	}
	v.cache[cle] = entree{id, now.Add(v.Duree)}
	v.mu.Unlock()
	return id, nil
}

func groupes(entetes []string) []string {
	var g []string
	for _, e := range entetes {
		for _, n := range strings.Split(e, ",") {
			if n = strings.TrimSpace(n); n != "" {
				g = append(g, n)
			}
		}
	}
	return g
}
