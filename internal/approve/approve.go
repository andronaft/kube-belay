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
	return Verdict{}, false
}

// ---- grants -------------------------------------------------------------------

// OneShot lets one retry of an approved request through: the same
// fingerprint (method, path, query, body) while the object is unchanged.
type OneShot struct {
	AskID       string
	Fingerprint string
	BeforeRV    string
	Existed     bool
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
// resource, subresource, namespace and user agent.
func SimilarKey(t policy.Target, r *classify.Request) string {
	return t.Context + "\x00" + r.Verb + "\x00" + r.GroupResource() + "\x00" + r.Subresource + "\x00" + r.Namespace + "\x00" + r.UserAgent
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
