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

type entree struct {
	user  string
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
	c := v.cookies(r)
	if c == "" {
		return "", ErrNonConnecte
	}
	cle := sha256.Sum256([]byte(c))
	now := v.Maintenant()
	v.mu.Lock()
	if e, ok := v.cache[cle]; ok && now.Before(e.expir) {
		v.mu.Unlock()
		return e.user, nil
	}
	v.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cookie", c)
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth2-proxy injoignable : %w", err)
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", ErrNonConnecte
	case resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("oauth2-proxy : statut %d", resp.StatusCode)
	}
	user := resp.Header.Get("X-Auth-Request-User")
	if !operateur.MatchString(user) {
		return "", fmt.Errorf("oauth2-proxy : identité invalide")
	}

	v.mu.Lock()
	if v.cache == nil || len(v.cache) >= tailleCache {
		v.cache = map[[32]byte]entree{}
	}
	v.cache[cle] = entree{user, now.Add(v.Duree)}
	v.mu.Unlock()
	return user, nil
}
