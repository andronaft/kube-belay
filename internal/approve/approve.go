// Package approve holds the requests that wait for a person, and the
// grants a person's answer creates.
//
// The proxy submits an Ask to the Queue and waits. A Frontend (the prompt in
// the `kube-belay serve` terminal in v0.1) takes asks from the queue and
// answers them. There is no network or file interface to the queue: the
// only way to answer is a Frontend running inside the kube-belay process.
package approve

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// Ask is one request waiting for a person.
type Ask struct {
	ID       string // "#7"
	Req      *classify.Request
	Target   policy.Target
	Peer     string
	Sim      *simulate.Simulation
	Blast    *blast.Blast
	Findings []consequence.Finding
	Changes  []consequence.Change
	Decision policy.Decision
	// Repeat explains why this is asked again ("" the first time).
	Repeat  string
	Created time.Time
	// Fingerprint identifies the identical request (see
	// classify.Request.Fingerprint); a retry of a request that stopped
	// waiting joins this ask instead of opening a second one.
	Fingerprint string
	// DetachedAt is when the request stopped waiting (zero while it waits).
	DetachedAt time.Time

	result   chan Verdict
	mu       sync.Mutex
	answered *Verdict
	detached bool
}

// Verdict is a person's answer.
type Verdict struct {
	Action policy.Action // Allow or Deny
	Note   string        // the person's note to the agent (deny with a note)
	// Similar asks for a grant that lets similar writes pass for a while.
	Similar bool
	At      time.Time
	// By is who answered: "" for the person, "kube-belay" when serve was
	// stopped with the ask open.
	By string
}

// NewAsk prepares an ask.
func NewAsk(id string) *Ask {
	return &Ask{ID: id, Created: time.Now(), result: make(chan Verdict, 1)}
}

// Result delivers the verdict to the waiting request.
func (a *Ask) Result() <-chan Verdict { return a.result }

// Detached reports whether the request stopped waiting.
func (a *Ask) Detached() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.detached
}

// Frontend shows asks to a person and answers them.
type Frontend interface {
	Run(ctx context.Context, q *Queue) error
}

// Queue is the list of pending asks, oldest first.
type Queue struct {
	mu      sync.Mutex
	pending []*Ask
	signal  chan struct{}
	// OnLate is called (outside the lock) when a person answers an ask whose
	// request already stopped waiting.
	OnLate func(a *Ask, v Verdict)
}

// NewQueue returns an empty queue.
func NewQueue() *Queue { return &Queue{signal: make(chan struct{}, 1)} }

// Submit adds an ask.
func (q *Queue) Submit(a *Ask) {
	q.mu.Lock()
	q.pending = append(q.pending, a)
	q.mu.Unlock()
	select {
	case q.signal <- struct{}{}:
	default:
	}
}

// Len is the number of unanswered asks.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

// Next blocks until an ask is pending and returns the oldest. It stays in
// the queue until answered.
func (q *Queue) Next(ctx context.Context) (*Ask, error) {
	for {
		q.mu.Lock()
		if len(q.pending) > 0 {
			a := q.pending[0]
			q.mu.Unlock()
			return a, nil
		}
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-q.signal:
		}
	}
}

// Answer records a person's verdict.
func (q *Queue) Answer(a *Ask, v Verdict) {
	if v.At.IsZero() {
		v.At = time.Now()
	}
	q.mu.Lock()
	for i, p := range q.pending {
		if p == a {
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			break
		}
	}
	more := len(q.pending) > 0
	q.mu.Unlock()
	if more {
		select {
		case q.signal <- struct{}{}:
		default:
		}
	}
	a.mu.Lock()
	if a.answered != nil {
		a.mu.Unlock()
		return
	}
	a.answered = &v
	late := a.detached
	a.mu.Unlock()
	if late {
		if q.OnLate != nil {
			q.OnLate(a, v)
		}
		return
	}
	a.result <- v
}

// Detach marks that the request stopped waiting (hold timeout or the client
// went away). If a verdict arrived in the meantime it is returned instead.
func (q *Queue) Detach(a *Ask) (Verdict, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.answered != nil {
		select {
		case v := <-a.result:
			return v, true
		default:
			return *a.answered, true
		}
	}
	a.detached = true
	a.DetachedAt = time.Now()
	return Verdict{}, false
}

// Reattach finds an unanswered ask for the same request whose client
// stopped waiting (the agent retried after the held answer), and lets the
// retry wait on it: one ask on the screen, not one per retry (M6).
func (q *Queue) Reattach(fingerprint string) (*Ask, bool) {
	if fingerprint == "" {
		return nil, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, a := range q.pending {
		a.mu.Lock()
		if a.Fingerprint == fingerprint && a.detached && a.answered == nil {
			a.detached = false
			a.DetachedAt = time.Time{}
			a.mu.Unlock()
			return a, true
		}
		a.mu.Unlock()
	}
	return nil, false
}

// ---- grants -------------------------------------------------------------------

// OneShot lets one retry of an approved request through: the same
// fingerprint (method, path, query, body), while what the dry run shows is
// what the person saw (Reviewed, a digest of the changes and findings).
type OneShot struct {
	AskID       string
	Fingerprint string
	Reviewed    string
	Expires     time.Time
}

// Grants stores one-shot and "similar" grants.
type Grants struct {
	mu       sync.Mutex
	oneShots map[string]OneShot
	similar  map[string]time.Time
	now      func() time.Time
}

// NewGrants returns an empty store.
func NewGrants() *Grants {
	return &Grants{oneShots: map[string]OneShot{}, similar: map[string]time.Time{}, now: time.Now}
}

// OneShotTTL is how long a late approval waits for its retry.
const OneShotTTL = 15 * time.Minute

// SimilarTTL is how long "yes to similar" lasts.
const SimilarTTL = 10 * time.Minute

// AddOneShot stores a late approval.
func (g *Grants) AddOneShot(o OneShot) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if o.Expires.IsZero() {
		o.Expires = g.now().Add(OneShotTTL)
	}
	g.oneShots[o.Fingerprint] = o
}

// TakeOneShot removes and returns the grant for a fingerprint.
func (g *Grants) TakeOneShot(fp string) (OneShot, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	o, ok := g.oneShots[fp]
	if !ok {
		return OneShot{}, false
	}
	delete(g.oneShots, fp)
	if g.now().After(o.Expires) {
		return OneShot{}, false
	}
	return o, true
}

// SimilarKey groups requests a "similar" grant covers: same context, verb,
// resource, subresource, namespace and user agent, and the same set of
// finding ids (H5 of the round-1 review: a grant given on a label patch
// covered a scale to zero).
func SimilarKey(t policy.Target, r *classify.Request, findings []consequence.Finding) string {
	return t.Context + "\x00" + r.Verb + "\x00" + r.GroupResource() + "\x00" + r.Subresource + "\x00" + r.Namespace + "\x00" + r.UserAgent + "\x00" + FindingSet(findings)
}

// FindingSet is the sorted, comma-separated finding ids ("" for none).
func FindingSet(fs []consequence.Finding) string {
	seen := map[string]bool{}
	var ids []string
	for _, f := range fs {
		if !seen[f.ID] {
			seen[f.ID] = true
			ids = append(ids, f.ID)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

// SimilarCovers reports whether a "similar" grant may cover a request at
// all: a write, not a delete, with no finding at or above high.
func SimilarCovers(r *classify.Request, findings []consequence.Finding) bool {
	return r.Class == classify.Write && r.Verb != "delete" && r.Verb != "deletecollection" &&
		consequence.MaxSeverity(findings).Rank() < consequence.High.Rank()
}

// AddSimilar stores a "similar" grant.
func (g *Grants) AddSimilar(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.similar[key] = g.now().Add(SimilarTTL)
}

// Similar reports whether a "similar" grant covers the key.
func (g *Grants) Similar(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	exp, ok := g.similar[key]
	if !ok {
		return false
	}
	if g.now().After(exp) {
		delete(g.similar, key)
		return false
	}
	return true
}
