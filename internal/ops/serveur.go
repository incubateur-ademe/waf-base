package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	EnvStatutAddr = "WAF_OPS_STATUT_ADDR"
	EnvStatutURL  = "WAF_OPS_STATUT_URL"
	statutCSP     = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// chargerStatut lit WAF_OPS_STATUT_ADDR et WAF_OPS_STATUT_URL. L'une ne va pas
// sans l'autre : servir la page sans contrôler qu'elle est protégée, ou
// contrôler une page qu'on ne sert pas, est une config incomplète.
func chargerStatut(getenv func(string) string) (addr, u string, err error) {
	addr, u = strings.TrimSpace(getenv(EnvStatutAddr)), strings.TrimSpace(getenv(EnvStatutURL))
	if addr == "" && u == "" {
		return "", "", nil
	}
	if addr == "" || u == "" {
		return "", "", fmt.Errorf("%s et %s vont ensemble", EnvStatutAddr, EnvStatutURL)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return "", "", fmt.Errorf("%s : <hôte>:<port> attendu", EnvStatutAddr)
	}
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil {
		return "", "", fmt.Errorf("%s : URL https attendue", EnvStatutURL)
	}
	return addr, u, nil
}

// HandlerStatut sert index.html du dossier d'état, et rien d'autre. Le
// fichier est relu à chaque requête : la boucle le réécrit après chaque audit.
func HandlerStatut(state string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", statutCSP)
		h.Set("Referrer-Policy", "no-referrer")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "méthode non permise", http.StatusMethodNotAllowed)
			return
		}
		b, err := os.ReadFile(filepath.Join(state, indexFile))
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "page pas encore écrite : elle l'est après le premier audit", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, "page illisible", http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	})
}

// HandlerConsole : la page de statut sur /, le formulaire d'ajout sur /ajout,
// et les boutons Provision et Déployer si ecr n'est pas nil.
func HandlerConsole(state string, src SourceAjout, ecr *Ecritures) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/ajout", HandlerAjout(src))
	if ecr != nil {
		ecr.Routes(mux)
	}
	mux.Handle("/", HandlerStatut(state))
	return mux
}

func ServirStatut(ctx context.Context, addr string, h http.Handler, logf func(string, ...any)) {
	servirSur(ctx, "page de statut", addr, h, logf)
}

func servirSur(ctx context.Context, nom, addr string, h http.Handler, logf func(string, ...any)) {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      dureeEcriture + 30*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	logf("%s servie sur %s", nom, addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logf("%s non servie : %v", nom, err)
	}
}

// GardeStatut demande la page par son URL publique, sans cookie ni
// redirection suivie. Une réponse 2xx veut dire que le forward-auth n'est plus
// devant : Coolify régénère les labels de l'app quand son domaine change, et
// retire alors le middleware sans bruit.
func GardeStatut(ctx context.Context, c *http.Client, u string, r *Rapport) {
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	cc := *c
	cc.Jar = nil
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		r.Notes = append(r.Notes, "page de statut : requête invalide")
		return
	}
	resp, err := cc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		r.Notes = append(r.Notes, fmt.Sprintf("page de statut : URL publique sans réponse : %v", err))
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		r.Ecarts = append(r.Ecarts, fmt.Sprintf("page de statut servie sans session sur %s (HTTP %d) : middleware sso-ops-protect absent des labels de waf-ops", u, resp.StatusCode))
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
	default:
		r.Notes = append(r.Notes, fmt.Sprintf("page de statut : HTTP %d sans session, 401 attendu", resp.StatusCode))
	}
}
