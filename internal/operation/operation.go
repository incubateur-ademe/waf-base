// Package operation porte le mécanisme commun des écritures de l'API : un
// plan vérifié, puis une opération suivie étape par étape et auditée.
package operation

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	RoleSecops = "secops"

	Pending    = "pending"
	Running    = "running"
	OK         = "ok"
	Skipped    = "skipped"
	Failed     = "failed"
	NoResponse = "no_response"

	Succeeded   = "succeeded"
	Interrupted = "interrupted"

	planTTL       = 15 * time.Minute
	planRetention = time.Hour
	runTimeout    = 3 * time.Minute
	maxPlans      = 500
	maxOperations = 200
)

type Caller struct {
	User string
	Role string
}

type Request struct {
	Action  string
	Startup *string
	Target  string
	Params  json.RawMessage
}

type Change struct {
	Label  string  `json:"label"`
	Before *string `json:"before"`
	After  *string `json:"after"`
}

type Outcome struct {
	Details string
}

// Draft est le résultat d'une vérification. Base identifie l'état de départ
// quand les changements seuls ne suffisent pas à voir qu'il a bougé.
type Draft struct {
	Changes []Change
	Notes   []string
	Confirm bool
	Base    string
	Steps   []string
	Run     func(context.Context, *Tracker) (Outcome, error)
}

// Action est une écriture, réservée à secops.
type Action func(context.Context, Caller, Request) (Draft, error)

type Plan struct {
	ID           string    `json:"id"`
	Action       string    `json:"action"`
	Startup      *string   `json:"startup"`
	Target       string    `json:"target"`
	Changes      []Change  `json:"changes"`
	Notes        []string  `json:"notes"`
	Confirmation *string   `json:"confirmation"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type Step struct {
	Name    string     `json:"name"`
	Result  string     `json:"result"`
	Detail  string     `json:"detail,omitempty"`
	EndedAt *time.Time `json:"ended_at,omitempty"`
}

type Operation struct {
	ID        string     `json:"id"`
	Action    string     `json:"action"`
	Startup   *string    `json:"startup"`
	Target    string     `json:"target"`
	Actor     string     `json:"actor"`
	Status    string     `json:"status"`
	Steps     []Step     `json:"steps"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Error     *Error     `json:"error,omitempty"`
}

type Field struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

// Error est un refus ou un échec destiné à l'appelant : aucun de ses champs
// ne porte de secret ni de réponse brute d'un service.
type Error struct {
	Title       string  `json:"title"`
	Status      int     `json:"status"`
	Detail      string  `json:"detail,omitempty"`
	Code        string  `json:"code"`
	OperationID string  `json:"operation_id,omitempty"`
	Fields      []Field `json:"fields,omitempty"`
}

func (e *Error) Error() string { return strings.TrimSuffix(e.Title+" : "+e.Detail, " : ") }

func Invalid(name, message string) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "invalid_params", Title: "Paramètres invalides", Fields: []Field{{name, message}}}
}

func NotFound(detail string) *Error {
	return &Error{Status: http.StatusNotFound, Code: "not_found", Title: "Introuvable", Detail: detail}
}

func NoChange(detail string) *Error {
	return &Error{Status: http.StatusConflict, Code: "no_change", Title: "Aucun changement", Detail: detail}
}

func PlanChanged() *Error {
	return &Error{Status: http.StatusConflict, Code: "plan_changed", Title: "Le plan a changé", Detail: "Relancez la vérification pour voir les nouveaux changements."}
}

func Upstream(detail string) *Error {
	return &Error{Status: http.StatusBadGateway, Code: "upstream_unavailable", Title: "Service indisponible", Detail: detail}
}

func forbidden() *Error {
	return &Error{Status: http.StatusForbidden, Code: "forbidden", Title: "Accès refusé", Detail: "Cette action n'est pas ouverte à votre rôle."}
}

type plan struct {
	Plan
	user      string
	request   Request
	base      string
	operation string
}

type Manager struct {
	Actions map[string]Action
	// Startups rend les startups auxquelles la table d'attribution rattache une cible.
	Startups func(ctx context.Context, target string) ([]string, error)
	// Reserve prend le verrou d'écriture de l'API, partagé avec l'ancien écran.
	Reserve func() (release func(), ok bool)
	Now     func() time.Time
	Log     *slog.Logger

	mu         sync.Mutex
	plans      map[string]*plan
	operations map[string]*Operation
	closed     bool
}

func (m *Manager) Plan(ctx context.Context, c Caller, r Request) (Plan, error) {
	d, err := m.prepare(ctx, c, r)
	if err != nil {
		e := m.public(err, r)
		if e.Status == http.StatusForbidden || e.Status == http.StatusNotFound {
			m.audit(c.User, r, "denied", e.Code, Outcome{Details: e.Detail})
		}
		return Plan{}, e
	}
	now := m.Now().UTC()
	p := &plan{user: c.User, request: r, base: d.Base, Plan: Plan{
		ID: newID(), Action: r.Action, Startup: r.Startup, Target: r.Target,
		Changes: d.Changes, Notes: append([]string{}, d.Notes...), ExpiresAt: now.Add(planTTL).Truncate(time.Second),
	}}
	if d.Confirm {
		p.Confirmation = &p.Target
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plans == nil {
		m.plans = map[string]*plan{}
	}
	for id, old := range m.plans {
		if now.Sub(old.ExpiresAt) > planRetention {
			delete(m.plans, id)
		}
	}
	evict(m.plans, maxPlans, func(p *plan) (time.Time, bool) { return p.ExpiresAt, true })
	m.plans[p.ID] = p
	return p.Plan, nil
}

func (m *Manager) Start(ctx context.Context, c Caller, planID string, confirmation *string) (Operation, error) {
	m.mu.Lock()
	p, ok := m.plans[planID]
	m.mu.Unlock()
	if !ok || p.user != c.User {
		return Operation{}, NotFound("Ce plan n'existe pas. Relancez la vérification.")
	}
	op, err := m.start(ctx, c, p, confirmation)
	if err != nil {
		e := m.public(err, p.request)
		result := "denied"
		if e.Status >= http.StatusInternalServerError {
			result = "failure"
		}
		m.audit(c.User, p.request, result, e.Code, Outcome{Details: e.Title})
		return Operation{}, e
	}
	return op, nil
}

func (m *Manager) start(ctx context.Context, c Caller, p *plan, confirmation *string) (Operation, error) {
	if err := m.usable(p); err != nil {
		return Operation{}, err
	}
	if p.Confirmation != nil && (confirmation == nil || *confirmation != *p.Confirmation) {
		return Operation{}, &Error{Status: http.StatusUnprocessableEntity, Code: "confirmation_mismatch", Title: "Confirmation incorrecte", Detail: "Le texte saisi ne correspond pas à la cible.",
			Fields: []Field{{"confirmation", "Retapez exactement la cible affichée dans le plan."}}}
	}
	release, ok := m.Reserve()
	if !ok {
		return Operation{}, &Error{Status: http.StatusConflict, Code: "operation_in_progress", Title: "Une opération est déjà en cours", Detail: "Réessayez quand elle sera terminée."}
	}
	started := false
	defer func() {
		if !started {
			release()
		}
	}()
	if err := m.usable(p); err != nil {
		return Operation{}, err
	}
	d, err := m.prepare(ctx, c, p.request)
	if err != nil {
		return Operation{}, err
	}
	if d.Base != p.base || !reflect.DeepEqual(d.Changes, p.Changes) || !slices.Equal(d.Notes, p.Notes) {
		return Operation{}, PlanChanged()
	}

	op := &Operation{ID: newID(), Action: p.Action, Startup: p.Startup, Target: p.Target, Actor: c.User, Status: Running, StartedAt: m.now()}
	for _, n := range d.Steps {
		op.Steps = append(op.Steps, Step{Name: n, Result: Pending})
	}
	if len(op.Steps) > 0 {
		op.Steps[0].Result = Running
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Operation{}, &Error{Status: http.StatusConflict, Code: "operation_in_progress", Title: "Redémarrage en cours", Detail: "Réessayez dans une minute."}
	}
	if m.operations == nil {
		m.operations = map[string]*Operation{}
	}
	evict(m.operations, maxOperations, func(o *Operation) (time.Time, bool) { return o.StartedAt, o.Status != Running })
	m.operations[op.ID] = op
	p.operation = op.ID
	started = true
	go m.run(op, p.request, d.Run, release)
	return op.copy(), nil
}

func (m *Manager) usable(p *plan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.operation != "" {
		return &Error{Status: http.StatusConflict, Code: "plan_used", Title: "Plan déjà exécuté", Detail: "Ce plan a déjà lancé une opération.", OperationID: p.operation}
	}
	if !m.Now().Before(p.ExpiresAt) {
		return &Error{Status: http.StatusConflict, Code: "plan_expired", Title: "Plan expiré", Detail: "Relancez la vérification."}
	}
	return nil
}

func (m *Manager) run(op *Operation, r Request, run func(context.Context, *Tracker) (Outcome, error), release func()) {
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	out, err := run(ctx, &Tracker{m, op})

	m.mu.Lock()
	defer m.mu.Unlock()
	if op.Status != Running {
		return
	}
	now := m.now()
	op.EndedAt = &now
	op.Status = Succeeded
	left := Step{Result: Skipped}
	if err != nil {
		op.Status = Failed
		left.Detail = "non exécutée"
		op.Error = m.public(err, r)
	}
	for i := range op.Steps {
		if s := &op.Steps[i]; s.Result == Pending || s.Result == Running {
			s.Result, s.Detail, s.EndedAt = left.Result, left.Detail, &now
		}
	}
	if err != nil {
		m.audit(op.Actor, r, "failure", op.Error.Code, Outcome{Details: op.Error.Detail})
		return
	}
	m.audit(op.Actor, r, "success", "", out)
}

func (m *Manager) Get(c Caller, id string) (Operation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	op, ok := m.operations[id]
	if !ok || c.Role != RoleSecops {
		return Operation{}, NotFound("Cette opération n'est plus suivie. Son résultat est dans l'historique.")
	}
	return op.copy(), nil
}

// Shutdown laisse une trace des opérations que l'arrêt du processus coupe.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for _, op := range m.operations {
		if op.Status == Running {
			now := m.now()
			op.Status, op.EndedAt = Interrupted, &now
			m.audit(op.Actor, Request{Action: op.Action, Startup: op.Startup, Target: op.Target}, Interrupted, "", Outcome{Details: "arrêt du service"})
		}
	}
}

func (m *Manager) prepare(ctx context.Context, c Caller, r Request) (Draft, error) {
	if c.Role != RoleSecops {
		return Draft{}, forbidden()
	}
	prepare, ok := m.Actions[r.Action]
	if !ok {
		return Draft{}, Invalid("action", "Action inconnue.")
	}
	d, err := prepare(ctx, c, r)
	if err != nil || r.Startup == nil {
		return d, err
	}
	owners, err := m.Startups(ctx, r.Target)
	if err != nil {
		return Draft{}, fmt.Errorf("attribution : %w", err)
	}
	if !slices.Contains(owners, *r.Startup) {
		return Draft{}, Invalid("startup", "Cette app n'est pas rattachée à cette startup.")
	}
	return d, nil
}

// public garde l'erreur brute dans les logs et rend un texte sans détail interne.
func (m *Manager) public(err error, r Request) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	m.Log.Error("opération impossible", "action", r.Action, "target", r.Target, "err", err)
	return Upstream("Un service nécessaire à cette action n'a pas répondu comme prévu. Réessayez, puis prévenez secops si le problème continue.")
}

func (m *Manager) audit(actor string, r Request, result, code string, o Outcome) {
	startup := ""
	if r.Startup != nil {
		startup = *r.Startup
	}
	m.Log.Info("audit", "kind", "audit", "source", "waf-ops", "actor", actor, "action", r.Action, "startup", startup,
		"target", r.Target, "result", result, "error_code", code, "details", o.Details)
}

func (m *Manager) now() time.Time { return m.Now().UTC().Truncate(time.Second) }

// Tracker reçoit l'avancement d'une opération.
type Tracker struct {
	m  *Manager
	op *Operation
}

// Step enregistre le résultat d'une étape et passe la suivante en cours. Une
// étape qui n'était pas annoncée est insérée avant l'étape en cours.
func (t *Tracker) Step(name, result, detail string) {
	t.m.mu.Lock()
	defer t.m.mu.Unlock()
	if t.op.Status != Running {
		return
	}
	now := t.m.now()
	done := Step{Name: name, Result: result, Detail: detail, EndedAt: &now}
	i := slices.IndexFunc(t.op.Steps, func(s Step) bool { return s.Name == name })
	if i < 0 {
		i = slices.IndexFunc(t.op.Steps, func(s Step) bool { return s.Result == Running })
		if i < 0 {
			i = len(t.op.Steps)
		}
		t.op.Steps = slices.Insert(t.op.Steps, i, done)
		return
	}
	t.op.Steps[i] = done
	if result == Failed {
		return
	}
	if slices.ContainsFunc(t.op.Steps, func(s Step) bool { return s.Result == Running }) {
		return
	}
	if n := slices.IndexFunc(t.op.Steps, func(s Step) bool { return s.Result == Pending }); n >= 0 {
		t.op.Steps[n].Result = Running
	}
}

func (o *Operation) copy() Operation {
	c := *o
	c.Steps = append([]Step{}, o.Steps...)
	return c
}

// evict retire les entrées les plus anciennes pour laisser une place sous max.
func evict[T any](entries map[string]T, max int, key func(T) (time.Time, bool)) {
	if len(entries) < max {
		return
	}
	type aged struct {
		id string
		at time.Time
	}
	var old []aged
	for id, e := range entries {
		if at, ok := key(e); ok {
			old = append(old, aged{id, at})
		}
	}
	slices.SortFunc(old, func(a, b aged) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) })
	for _, e := range old[:min(len(old), len(entries)-max+1)] {
		delete(entries, e.id)
	}
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
