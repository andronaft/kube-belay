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
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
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
	// Reviewed is the digest of what the box shows (the dry-run state, the
	// whole changed values, the findings): a retry joins this ask only when
	// its own dry run has the same digest (R2-H2 of the round-2 review).
	Reviewed string
	// Helm is set for a read of a Helm release's records: which Secrets the
	// answer would hold (names only), read before asking.
	Helm *HelmListing
	// Flood is how many asks this agent raised in the last minute, when that
	// is more than FloodAsks (0 otherwise): the box offers [p].
	Flood int

	result    chan Verdict
	nudge     chan string // news for the prompt on screen (the request stopped waiting)
	mu        sync.Mutex
	answered  *Verdict
	detached  bool
	cancelled chan struct{}
}

// FloodAsks is how many asks in FloodWindow make the box offer [p]; PauseFor
// is how long [p] pauses the agent.
const (
	FloodAsks   = 10
	FloodWindow = time.Minute
	PauseFor    = 5 * time.Minute
)

// HelmListing names what a read of a release's records would return:
// the genuine records (they reach the agent's Helm with the chart's values)
// and the other Secrets, which kube-belay removes from the answer.
type HelmListing struct {
	Release, Namespace string
	Records, Others    []string
	Err                error // the names could not be read
}

// BatchKey groups asks that come from one client invocation: the same TCP
// connection (kubectl, helm and client-go programs keep one) and user
// agent.
func (a *Ask) BatchKey() string { return a.Peer + "\x00" + a.Req.UserAgent }

// Done is closed when the ask is withdrawn because its request stopped
// waiting for good (the client went away); the prompt then closes.
func (a *Ask) Done() <-chan struct{} { return a.cancelled }

// Verdict is a person's answer.
type Verdict struct {
	Action policy.Action // Allow or Deny
	Note   string        // the person's note to the agent (deny with a note)
	// Similar asks for a grant that lets similar writes pass for a while.
	Similar bool
	// Rest asks for "yes to the rest of this command".
	Rest bool
	// Pause (with Deny) pauses the agent for PauseFor: every request that
	// would ask is refused meanwhile.
	Pause bool
	At    time.Time
	// By is who answered: "" for the person, "kube-belay" when serve was
	// stopped with the ask open.
	By string
}

// NewAsk prepares an ask.
func NewAsk(id string) *Ask {
	return &Ask{ID: id, Created: time.Now(), result: make(chan Verdict, 1), cancelled: make(chan struct{}), nudge: make(chan string, 1)}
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

// Submit adds asks (several at once are seen together by Next and Batch).
func (q *Queue) Submit(asks ...*Ask) {
	q.mu.Lock()
	q.pending = append(q.pending, asks...)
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
	select {
	case a.nudge <- fmt.Sprintf("  %s: the agent stopped waiting at %s. A yes now lets the exact same request through once, within 15 minutes, if it still does the same.", a.ID, a.DetachedAt.Format("15:04:05")):
	default:
	}
	return Verdict{}, false
}

// Cancel withdraws an ask whose client went away: it leaves the queue and
// its prompt closes. If a verdict arrived in the meantime it is returned.
func (q *Queue) Cancel(a *Ask) (Verdict, bool) {
	a.mu.Lock()
	if a.answered != nil {
		defer a.mu.Unlock()
		select {
		case v := <-a.result:
			return v, true
		default:
			return *a.answered, true
		}
	}
	a.answered = &Verdict{Action: policy.Deny, By: "agent", Note: "the agent stopped waiting"}
	close(a.cancelled)
	a.mu.Unlock()
	q.remove(a)
	return Verdict{}, false
}

// Cancelled reports whether the ask was withdrawn.
func (a *Ask) Cancelled() bool {
	select {
	case <-a.cancelled:
		return true
	default:
		return false
	}
}

func (q *Queue) remove(a *Ask) {
	q.mu.Lock()
	for i, p := range q.pending {
		if p == a {
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			break
		}
	}
	q.mu.Unlock()
	select {
	case q.signal <- struct{}{}:
	default:
	}
}

// StopAll answers every pending ask with v (kube-belay is stopping), so
// each held request gets a clear refusal before the server closes.
func (q *Queue) StopAll(v Verdict) int {
	q.mu.Lock()
	all := append([]*Ask(nil), q.pending...)
	q.mu.Unlock()
	for _, a := range all {
		q.Answer(a, v)
	}
	return len(all)
}

// Batch returns the pending asks from the same client as a, oldest first
// (a included).
func (q *Queue) Batch(a *Ask) []*Ask {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []*Ask
	for _, p := range q.pending {
		if p == a || p.Peer != "" && p.BatchKey() == a.BatchKey() && !p.Cancelled() {
			out = append(out, p)
		}
	}
	return out
}

// Reattach finds an unanswered ask for the same request whose client
// stopped waiting (the agent retried after the held answer), and lets the
// retry wait on it: one ask on the screen, not one per retry (M6). The
// retry joins only when what its dry run shows (reviewed) is what the ask
// shows; otherwise joined is false and a is that older ask, so the retry
// is asked on its own (R2-H2 of the round-2 review).
func (q *Queue) Reattach(fingerprint, reviewed string) (a *Ask, joined bool) {
	if fingerprint == "" {
		return nil, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	var stale *Ask
	for _, p := range q.pending {
		p.mu.Lock()
		if p.Fingerprint == fingerprint && p.detached && p.answered == nil {
			if p.Reviewed != reviewed {
				stale = p
				p.mu.Unlock()
				continue
			}
			p.detached = false
			p.DetachedAt = time.Time{}
			select { // the request waits again: no "stopped waiting" news
			case <-p.nudge:
			default:
			}
			p.mu.Unlock()
			return p, true
		}
		p.mu.Unlock()
	}
	return stale, false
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
	rest     map[string]*Rest
	helm     map[string]*Helm
	denies   map[string]Deny
	now      func() time.Time
}

// NewGrants returns an empty store.
func NewGrants() *Grants {
	return &Grants{oneShots: map[string]OneShot{}, similar: map[string]time.Time{}, rest: map[string]*Rest{}, helm: map[string]*Helm{}, denies: map[string]Deny{}, now: time.Now}
}

// Rest is "yes to the rest of this command": the plain writes that follow
// from the same client connection, in the same namespace, pass while it
// keeps sending (see RestCovers).
type Rest struct {
	AskID     string
	Namespace string
	Count     int
	last      time.Time
	until     time.Time
}

// RestIdle, RestMax and RestMaxCount bound a "rest of this command" grant:
// it ends when the client is quiet for RestIdle, after RestMax, or after
// RestMaxCount writes, whichever comes first.
const (
	RestIdle     = 10 * time.Second
	RestMax      = 2 * time.Minute
	RestMaxCount = 20
)

// AddRest starts a "rest of this command" grant for a client, for writes
// in namespace ns.
func (g *Grants) AddRest(batchKey, askID, ns string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.rest[batchKey] = &Rest{AskID: askID, Namespace: ns, last: now, until: now.Add(RestMax)}
}

// TakeRest reports whether a "rest" grant covers another write from the
// client (a plain write in the grant's namespace, see RestCovers), and
// counts it.
func (g *Grants) TakeRest(batchKey string, r *classify.Request, sim *simulate.Simulation, findings []consequence.Finding) (Rest, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rest, ok := g.rest[batchKey]
	now := g.now()
	if !ok || now.After(rest.until) || now.Sub(rest.last) > RestIdle || rest.Count >= RestMaxCount {
		delete(g.rest, batchKey)
		return Rest{}, false
	}
	if !RestCovers(r, sim, findings) || r.Namespace != rest.Namespace {
		return Rest{}, false
	}
	rest.last = now
	rest.Count++
	return *rest, true
}

// HelmIdle and HelmMax bound a Helm release grant: this client's record reads
// and writes for one release, from one connection, after the person said
// yes to a request of that release.
const (
	HelmIdle = 30 * time.Second
	HelmMax  = 10 * time.Minute
)

// Helm is a Helm release grant.
type Helm struct {
	AskID string
	Count int
	last  time.Time
	until time.Time
}

// HelmKey is the connection (address and user agent, never the user agent
// alone), the release's namespace and its name.
func HelmKey(batchKey, ns, release string) string {
	return batchKey + "\x00" + ns + "\x00" + release
}

// AddHelm starts or extends a Helm release grant.
func (g *Grants) AddHelm(key, askID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if h, ok := g.helm[key]; ok && !now.After(h.until) {
		h.last = now
		return
	}
	g.helm[key] = &Helm{AskID: askID, last: now, until: now.Add(HelmMax)}
}

// TakeHelm reports whether a Helm release grant covers one more record
// request, and counts it.
func (g *Grants) TakeHelm(key string) (Helm, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h, ok := g.helm[key]
	now := g.now()
	if !ok || now.After(h.until) || now.Sub(h.last) > HelmIdle {
		delete(g.helm, key)
		return Helm{}, false
	}
	h.last = now
	h.Count++
	return *h, true
}

// Deny remembers a no for the identical retry of a connect request
// (kubectl's WebSocket-to-SPDY fallback), so the person is not asked twice
// and the agent gets the note.
type Deny struct {
	AskID   string
	Note    string
	Expires time.Time
}

// AddDeny remembers a no for a fingerprint.
func (g *Grants) AddDeny(fp string, d Deny) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.denies[fp] = d
}

// TakeDeny returns a remembered no for a fingerprint, once.
func (g *Grants) TakeDeny(fp string) (Deny, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := g.denies[fp]
	delete(g.denies, fp)
	if !ok || g.now().After(d.Expires) {
		return Deny{}, false
	}
	return d, true
}

// plainResources are the kinds "yes to the rest" and a batch yes may cover
// without showing each write, and only when the write creates a new object:
// ConfigMaps, ServiceAccounts, Events and ClusterIP Services without
// externalIPs. Round 3 shrank the list: Services with externalIPs or of
// type LoadBalancer, HPAs, PodDisruptionBudgets, Ingresses, PVCs and
// changes to existing objects passed unseen and were not harmless
// (externalIPs steer every pod's traffic, an HPA scales down, a PDB blocks
// drains, a ConfigMap in kube-system can be aws-auth: R3-H2 of the round-3
// review). Pods and everything with a pod template, RBAC, Secrets,
// webhooks, CRDs, nodes, namespaces and custom resources were never in it
// (R2-H1 of the round-2 review).
var plainResources = map[string]bool{
	"configmaps": true, "serviceaccounts": true, "services": true,
	"events": true, "events.k8s.io/events": true,
}

// PlainKinds names what "yes to the rest" covers, for the prompt.
const PlainKinds = "new ConfigMaps, ServiceAccounts, Events and ClusterIP Services without externalIPs, none named like the cluster's own (kubernetes, kube-dns, kube-root-ca.crt, default)"

// ProtectedNamespace reports whether writes in ns are always shown one by
// one: [r], [a] and a batch yes never cover them.
func ProtectedNamespace(ns string) bool {
	return ns == "kube-system" || ns == "kube-public" || ns == "kube-node-lease"
}

// RestCovers reports whether "yes to the rest" (and a batch yes) may cover
// a write the person was not shown: the creation of a new object of a
// plain kind (sim says it did not exist), in a namespace that is not
// protected, with no finding above info, not of a reserved name (a
// Service kubernetes or kube-dns, a ConfigMap kube-root-ca.crt, a
// ServiceAccount default); a Service only of type ClusterIP without
// externalIPs.
func RestCovers(r *classify.Request, sim *simulate.Simulation, findings []consequence.Finding) bool {
	if r.Class != classify.Write || r.Verb == "delete" || r.Verb == "deletecollection" || !plainResources[r.GroupResource()] ||
		r.Subresource != "" || r.Namespace == "" || ProtectedNamespace(r.Namespace) || r.Aggregated != "" ||
		consequence.MaxSeverity(findings).Rank() > consequence.Info.Rank() {
		return false
	}
	if sim == nil || sim.Err != nil || sim.Rejected != nil || sim.Before != nil || sim.After == nil {
		return false // not known to be a new object
	}
	if reservedNames[r.GroupResource()+"/"+kobj.Name(sim.After)] {
		return false
	}
	if r.GroupResource() == "services" {
		t := kobj.Str(sim.After, "spec", "type")
		return (t == "" || t == "ClusterIP") && len(kobj.Slice(sim.After, "spec", "externalIPs")) == 0
	}
	return true
}

// reservedNames are names the cluster gives meaning to, in any namespace:
// [r] and a batch yes never cover a new object of this name (R4-M3 of the
// round-4 review: a Service named kubernetes passed under [r]; the
// kubelet hands its address to every new pod of the namespace as the API
// server's).
var reservedNames = map[string]bool{
	"services/kubernetes": true, "services/kube-dns": true,
	"configmaps/kube-root-ca.crt": true, "serviceaccounts/default": true,
}

// riskyResources are never covered by "yes to similar" either: one more
// write of these can hand out the cluster, or move a Service's traffic
// (EndpointSlices, Endpoints, Gateway API objects: R4-M2 of the round-4
// review).
func riskyResource(r *classify.Request) bool {
	switch r.Group {
	case "rbac.authorization.k8s.io", "admissionregistration.k8s.io", "apiextensions.k8s.io", "apiregistration.k8s.io", "certificates.k8s.io",
		"discovery.k8s.io", "gateway.networking.k8s.io":
		return true
	}
	return r.Group == "" && (r.Resource == "nodes" || r.Resource == "namespaces" || r.Resource == "endpoints")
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
// all: a write, not a delete, not RBAC, admission, CRDs, APIServices,
// certificates, nodes or namespaces, not in kube-system, kube-public or
// kube-node-lease, with no finding at or above high.
func SimilarCovers(r *classify.Request, findings []consequence.Finding) bool {
	return r.Class == classify.Write && r.Verb != "delete" && r.Verb != "deletecollection" && !riskyResource(r) &&
		!ProtectedNamespace(r.Namespace) && r.Aggregated == "" && consequence.MaxSeverity(findings).Rank() < consequence.High.Rank()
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
