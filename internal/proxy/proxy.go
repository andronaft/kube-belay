// Package proxy is the HTTP handler between the agent and the API server:
// authenticate the session token, classify, simulate writes, evaluate the
// consequence rules and the policy, wait for a person when asked, then
// forward the exact buffered bytes or refuse with a Kubernetes Status.
package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/message"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/simulate"
	"github.com/andronaft/kube-belay/internal/upstream"
)

// ConnectRetryWindow is how long a yes to exec or port-forward also covers
// the client's identical protocol-fallback retry.
const ConnectRetryWindow = 30 * time.Second

// BodyTimeout is how long a request body may take to arrive.
const BodyTimeout = 30 * time.Second

// SimLimit is how many dry runs (with their blast walks) run at once.
const SimLimit = 4

// MaxWaiting is how many requests may wait for a person at once; more are
// refused (each keeps its body, up to MaxBody, in memory: R2-L5 of the
// round-2 review).
const MaxWaiting = 64

// MaxBody is the largest write body kube-belay buffers (the API server's
// default request size limit is 3 MiB).
const MaxBody = 3 << 20

// Logger receives audit events (audit.Writer in production).
type Logger interface{ Log(e audit.Event) error }

// Printer gets one line per request for the serve terminal.
type Printer interface {
	Printf(format string, args ...any)
}

// Server is the proxy.
type Server struct {
	Up       *upstream.Upstream
	Session  *session.Session
	Queue    *approve.Queue
	Grants   *approve.Grants
	Log      Logger
	Out      Printer
	Sim      *simulate.Simulator
	Blast    *blast.Calculator
	Now      func() time.Time
	seq      atomic.Int64
	pol      atomic.Pointer[policy.Policy]
	hold     atomic.Int64 // how long a request waits for a person, in ns
	normal   *httputil.ReverseProxy
	upgrades *httputil.ReverseProxy
	// secretSafe forwards requests on Secrets whose answers must lose their
	// values (see secrets.go).
	secretSafe *httputil.ReverseProxy
	// helmSafe forwards reads of Helm release records: only genuine
	// records keep their values (see helm.go).
	helmSafe *httputil.ReverseProxy
	simSem   chan struct{}
	tblSem   chan struct{} // Secret tables buffered at once
	agg      aggregatedCache
	oob      outOfBand

	// observe forwards everything: every write is still dry-run,
	// explained on the screen and logged with what would have happened,
	// but nothing is blocked or held. It protects nothing.
	observe atomic.Bool
	Stats   Stats
	// preview is set in preview mode (see preview.go): writes are answered
	// with their dry run and handed to it, never forwarded.
	preview func(*approve.Ask)

	floodMu     sync.Mutex
	asks        []time.Time // when the last asks were raised (FloodWindow)
	pausedUntil time.Time   // the person pressed [p]

	// Reads that pass are counted, not printed one by one, unless
	// showReads is set (serve --show-reads): kubectl drain's polling used
	// to print 30 lines in 30 s and scroll a prompt away. Each read is in
	// the log either way.
	showReads  atomic.Bool
	readsMu    sync.Mutex
	readsN     int       // reads passed and not printed yet
	readsSince time.Time // the first of them

	qs quietState // serve --policy quiet (see quiet.go)
}

// ReadsEvery is how often at most the count of reads not shown is printed
// while reads keep passing; it is also printed before the next other line.
const ReadsEvery = 10 * time.Second

// New wires a server. Call it once, then use it as an http.Handler.
func New(up *upstream.Upstream, sess *session.Session, pol *policy.Policy, q *approve.Queue, log Logger, out Printer) *Server {
	s := &Server{
		Up: up, Session: sess, Queue: q, Grants: approve.NewGrants(), Log: log, Out: out,
		Sim:    &simulate.Simulator{Client: up.Client, Base: up.Server},
		Blast:  &blast.Calculator{Dynamic: up.Dynamic, Discovery: up.Discovery, Budget: pol.BlastBudget.Duration},
		Now:    time.Now,
		simSem: make(chan struct{}, SimLimit),
		tblSem: make(chan struct{}, SimLimit),
	}
	s.SetPolicy(pol)
	s.normal = s.reverseProxy(up.Transport)
	s.upgrades = s.reverseProxy(up.Upgrade)
	s.secretSafe = s.reverseProxy(up.Transport)
	s.secretSafe.ModifyResponse = func(resp *http.Response) error { _ = clusterWarnings(resp); return redactSecretAnswer(resp) }
	s.helmSafe = s.reverseProxy(up.Transport)
	s.helmSafe.ModifyResponse = func(resp *http.Response) error { _ = clusterWarnings(resp); return filterHelmAnswer(resp) }
	q.OnLate = s.late
	return s
}

// SetPolicy replaces the policy and its hold time. serve sets it once; the
// tests change it between cases while other requests may still run.
func (s *Server) SetPolicy(p *policy.Policy) {
	s.pol.Store(p)
	s.SetHold(p.HoldTimeout.Duration)
	if s.Blast != nil {
		s.Blast.SetBudget(p.BlastBudget.Duration)
	}
}

// SetObserve turns observe mode on or off.
func (s *Server) SetObserve(on bool) { s.observe.Store(on) }

// SetShowReads prints a line for every read that passes (serve
// --show-reads); by default they are counted.
func (s *Server) SetShowReads(on bool) { s.showReads.Store(on) }

// hiddenRead counts one read that passed without a line of its own.
func (s *Server) hiddenRead() {
	now := s.now()
	s.readsMu.Lock()
	if s.readsN == 0 {
		s.readsSince = now
	}
	s.readsN++
	due := now.Sub(s.readsSince) >= ReadsEvery
	s.readsMu.Unlock()
	if due {
		s.flushReads()
	}
}

// flushReads prints how many reads passed without a line since when.
func (s *Server) flushReads() {
	s.readsMu.Lock()
	n, since := s.readsN, s.readsSince
	s.readsN = 0
	s.readsMu.Unlock()
	if n == 0 || s.Out == nil {
		return
	}
	s.Out.Printf("%s  read   %d read(s) passed since %s (--show-reads shows each)", s.clock(), n, since.Format("15:04:05"))
}

// SetHold changes how long a request waits for a person.
func (s *Server) SetHold(d time.Duration) { s.hold.Store(int64(d)) }

// Policy is the policy in use.
func (s *Server) Policy() *policy.Policy { return s.pol.Load() }

func (s *Server) target() policy.Target {
	return policy.Target{Context: s.Up.Context, Cluster: s.Up.Server.String()}
}

func (s *Server) reverseProxy(rt http.RoundTripper) *httputil.ReverseProxy {
	base := s.Up.Server
	return &httputil.ReverseProxy{
		Transport:      rt,
		FlushInterval:  -1,
		ModifyResponse: clusterWarnings,
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL.Scheme = base.Scheme
			out.URL.Host = base.Host
			out.URL.Path = strings.TrimSuffix(base.Path, "/") + pr.In.URL.Path
			out.URL.RawPath = ""
			out.Host = ""
			// The agent's session token must never reach the API server; the
			// upstream transport adds the real credentials.
			out.Header.Del("Authorization")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			if withheld(w, err) {
				s.printf("%s  kube-belay withheld an answer on a Secret: %s", s.clock(), consequence.SafeText(err.Error(), 200))
				return
			}
			// The agent gets a fixed text; the detail (which can name a
			// credential plugin or a cloud profile) goes to the person (L3).
			s.printf("%s  kube-belay could not reach the API server: %s", s.clock(), consequence.SafeText(err.Error(), 300))
			writeStatus(w, http.StatusBadGateway, metav1.StatusReasonServiceUnavailable, message.Upstream(), nil)
		},
	}
}

func isUpgrade(r *http.Request) bool { return classify.IsUpgrade(r.Header) }

// request carries one request through the pipeline.
type request struct {
	id       string
	r        *http.Request
	req      *classify.Request
	sim      *simulate.Simulation
	blast    *blast.Blast
	findings []consequence.Finding
	changes  []consequence.Change
	decision policy.Decision
	started  time.Time
	hide     bool               // remove Secret values from the answer whatever the class
	helm     *helmFilter        // a read of a Helm release's records: only genuine records keep their values
	in       *consequence.Input // what the rules saw (quiet mode reads the autoscalers from it)
	quietWhy string             // why quiet mode asks, for the box
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.Session.CheckToken(r.Header.Get("Authorization")) {
		s.logEvent(audit.Event{Event: "request", Method: r.Method, Path: r.URL.Path, UA: r.UserAgent(), Peer: r.RemoteAddr,
			Verdict: &audit.Verdict{Action: "deny", By: "kube-belay", Reason: "no valid session token"}, Status: http.StatusUnauthorized})
		writeStatus(w, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, message.Unauthorized(), nil)
		return
	}
	if s.Session.Expired(s.now()) {
		s.logEvent(audit.Event{Event: "request", Method: r.Method, Path: r.URL.Path, UA: r.UserAgent(), Peer: r.RemoteAddr,
			Verdict: &audit.Verdict{Action: "deny", By: "kube-belay", Reason: "the session is over"}, Status: http.StatusUnauthorized})
		writeStatus(w, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, message.Expired(), nil)
		return
	}
	// Only exec, attach, port-forward and proxy may switch protocols; their
	// bodies are streams. Every other request with a body is buffered, so
	// what is dry-run, shown and forwarded is the same bytes. A write that
	// asks for an upgrade is refused: it would stream a body nobody saw (L2).
	pre := classify.Classify(r, nil)
	if pre.Upgrade && pre.Class != classify.Connect && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeStatus(w, http.StatusBadRequest, metav1.StatusReasonBadRequest, message.UpgradeRefused(), nil)
		s.logEvent(audit.Event{Event: "request", Method: r.Method, Path: r.URL.Path, UA: r.UserAgent(), Peer: r.RemoteAddr,
			Verdict: &audit.Verdict{Action: "deny", By: "kube-belay", Reason: "protocol upgrade on a request that is not exec, attach, port-forward or proxy"}, Status: http.StatusBadRequest})
		return
	}
	var body []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead && !(pre.Upgrade && pre.Class == classify.Connect) {
		// A slow body must not tie up the proxy for ever (L11).
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(BodyTimeout))
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		_ = rc.SetReadDeadline(time.Time{})
		if err != nil {
			writeStatus(w, http.StatusBadRequest, metav1.StatusReasonBadRequest, "kube-belay: could not read the request body", nil)
			return
		}
		if len(b) > MaxBody {
			writeStatus(w, http.StatusRequestEntityTooLarge, metav1.StatusReasonRequestEntityTooLarge, message.TooLarge(MaxBody), nil)
			return
		}
		body = b
	}
	p := &request{id: "#" + strconv.FormatInt(s.seq.Add(1), 10), r: r, req: classify.Classify(r, body), started: s.now()}
	s.aggregated(p.req)
	helmRead(p)
	s.handle(w, p, "")
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// handle decides and acts. repeat is set when the request is asked again;
// a write whose p.sim is already set is not simulated again.
func (s *Server) handle(w http.ResponseWriter, p *request, repeat string) {
	req := p.req
	t := s.target()
	simulated := req.Class == classify.Write
	if simulated && p.sim == nil {
		s.simulate(p)
	}
	if simulated && req.Verb == "create" && req.Name == "" && req.Subresource == "" && p.sim.After != nil {
		req.CreateName = createName(p.sim.After)
	}
	if simulated && (req.Verb == "patch" || req.Verb == "update") && req.Subresource == "" {
		// A server-side apply of an object that does not exist creates it:
		// it is named a create, not a patch.
		req.Creates = p.sim.Err == nil && p.sim.Rejected == nil && p.sim.Before == nil && p.sim.After != nil
	}
	if simulated && req.Verb == "deletecollection" {
		req.Targets = nil
		if p.sim.Err == nil && p.sim.Rejected == nil && p.sim.After != nil && kobj.Kind(p.sim.After) != "Status" {
			req.Targets = []string{}
			for _, it := range kobj.Slice(p.sim.After, "items") {
				req.Targets = append(req.Targets, kobj.Str(it, "metadata", "name"))
			}
		}
	}
	if simulated && tokenSecret(p) {
		// A service-account token Secret (the token controller fills it
		// with a long-lived token, R3-M3) or a bootstrap token in
		// kube-system (R4-M1): a credential request like a TokenRequest.
		req.Class = classify.Credential
	}
	p.decision = s.Policy().Decide(t, req, policy.Facts{Simulated: simulated, Findings: p.findings, Blast: p.blast})
	if s.preview != nil {
		s.previewed(w, p)
		return
	}
	if s.observe.Load() {
		s.observed(w, p)
		return
	}
	if redactedRoundTrip(p) {
		s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "a Secret written back from kube-belay's answer with its values emptied"}, message.RedactedSecretWrite(p.id, req))
		return
	}

	// A dry run the API server refused: the real write would fail the same
	// way, so nothing is forwarded and the agent gets the server's own
	// error (unless a rule denies it outright).
	if simulated && p.sim.Rejected != nil && p.decision.Action != policy.Deny {
		s.answerRejected(w, p)
		return
	}
	switch p.decision.Action {
	case policy.Allow:
		s.forward(w, p, audit.Verdict{Action: "allow", By: "policy"}, nil)
		return
	case policy.Deny:
		s.deny(w, p, audit.Verdict{Action: "deny", By: "policy", Reason: p.decision.Rule}, message.Denied(p.id, req, p.decision))
		return
	}

	// A write the dry run shows changes nothing passes without a person
	// (it is logged): agents re-apply all the time.
	if why := noop(p); why != "" {
		s.forward(w, p, audit.Verdict{Action: "allow", By: "kube-belay", Reason: why}, []string{message.NoChangeWarning(p.id)})
		return
	}
	// This client's Helm release records, after a yes to the same release
	// (writes only when they change nothing but the status: KB154).
	if s.helmCovered(w, p) {
		return
	}
	// A list of Secret names (a table without values) is a read, and so is
	// a plain list with the values removed.
	if s.secretsTable(w, p) || s.secretsNamesOnly(w, p) {
		return
	}
	// Quiet mode: one of four recognised changes passes without a person.
	if s.quietly(w, p) {
		return
	}

	fp := req.Fingerprint(t.Context)
	// A no to exec or port-forward also answers kubectl's identical retry
	// over the other protocol, with the same note.
	if d, ok := s.Grants.TakeDeny(fp); ok {
		s.deny(w, p, audit.Verdict{Action: "deny", By: "person", Reason: d.Note, Grant: "the same answer as " + d.AskID}, message.Rejected(d.AskID, req, d.Note))
		return
	}
	// Ask. A late approval of this exact request may already be waiting.
	if g, ok := s.Grants.TakeOneShot(fp); ok {
		if g.Reviewed == "" || g.Reviewed == reviewed(p) {
			s.forward(w, p, audit.Verdict{Action: "allow", By: "grant", Grant: "one-shot from " + g.AskID}, []string{message.ApprovedWarning(g.AskID, "")})
			return
		}
		repeat = fmt.Sprintf("a person approved %s, but what it does is not what they saw any more", g.AskID)
	}
	batch := p.r.RemoteAddr + "\x00" + req.UserAgent
	if g, ok := s.Grants.TakeRest(batch, req, p.sim, p.findings); ok {
		s.forward(w, p, audit.Verdict{Action: "allow", By: "grant", Grant: fmt.Sprintf("the rest of %s's command (%d of at most %d)", g.AskID, g.Count, approve.RestMaxCount)},
			[]string{message.RestWarning(g.AskID)})
		return
	}

	rev := reviewed(p)
	a, joined := s.Queue.Reattach(fp, rev)
	if joined {
		s.printf("%s  %-6s RETRY  %s is the same request as %s, still waiting for you", s.clock(), short(req.Class), p.id, a.ID)
		s.logRequest(p, &audit.Verdict{Action: "held", By: "kube-belay"}, 0, "the same request as "+a.ID+", which is still waiting")
	} else {
		if a != nil && repeat == "" {
			repeat = fmt.Sprintf("the same command as %s, but its dry run now shows something different from what %s shows", a.ID, a.ID)
		}
		if until, paused := s.paused(); paused {
			s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "the person paused the agent until " + until}, message.Paused(p.id, req, until))
			return
		}
		if s.Queue.Len() >= MaxWaiting {
			s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "too many requests waiting for a person"}, message.TooManyWaiting(MaxWaiting))
			return
		}
		a = approve.NewAsk(p.id)
		a.Req, a.Target, a.Peer, a.Sim, a.Blast, a.Findings, a.Changes, a.Decision, a.Repeat, a.Fingerprint, a.Reviewed =
			req, t, p.r.RemoteAddr, p.sim, p.blast, p.findings, p.changes, p.decision, repeat, fp, rev
		a.Flood = s.countAsk()
		a.Quiet = p.quietWhy
		if p.helm != nil {
			a.Helm = &approve.HelmListing{Release: p.helm.release, Namespace: p.helm.ns}
			a.Helm.Records, a.Helm.Others, a.Helm.Err = s.helmListing(p.r.Context(), p)
		}
		s.printf("%s  %-6s HOLD   %s %s %s", s.clock(), short(req.Class), p.id, req.Action(), consequence.SafeText(req.Target(), 100))
		s.logRequest(p, &audit.Verdict{Action: "held", By: "kube-belay"}, 0, "waiting for a person")
		s.watchRefused(p, false) // a change made some other way while it waits is out of band too
		s.Queue.Submit(a)
	}

	hold := time.Duration(s.hold.Load())
	if hold <= 0 {
		hold = 100 * time.Second
	}
	timer := time.NewTimer(hold)
	defer timer.Stop()
	var v approve.Verdict
	select {
	case v = <-a.Result():
	case <-timer.C:
		var ok bool
		if v, ok = s.Queue.Detach(a); !ok {
			s.printf("%s  %-6s WAITING %s: the agent was told to wait; your answer still counts for an exact retry", s.clock(), short(req.Class), a.ID)
			text := message.Held(a.ID, req, p.decision)
			s.deny(w, p, audit.Verdict{Action: "held", By: "kube-belay", Reason: "hold time ran out", WaitMs: s.since(p)}, text)
			return
		}
	case <-p.r.Context().Done():
		// The client gave up (its own timeout, or the agent's tool killed
		// it): the prompt closes, nothing is sent, and the log says so.
		// Nothing is forwarded to a client that is gone, even when the
		// person answered at the same moment.
		reason := "the client stopped waiting; the prompt was closed"
		if v, answered := s.Queue.Cancel(a); answered {
			reason = fmt.Sprintf("the client stopped waiting just as the person answered (%s); nothing was sent", v.Action)
		} else {
			s.printf("%s  %-6s CLOSED %s: the agent stopped waiting; nothing was sent", s.clock(), short(req.Class), a.ID)
		}
		s.logRequest(p, &audit.Verdict{Action: "abandoned", By: "agent", Reason: reason, WaitMs: s.since(p)}, 0, "")
		return
	}
	if v.Action != policy.Allow {
		text := message.Rejected(a.ID, req, v.Note)
		switch {
		case v.By == "kube-belay":
			text = message.Stopped(a.ID, req)
		case v.Pause:
			text = message.Paused(a.ID, req, s.pause())
		}
		// Many asks in a minute are not added to the agent's text: on
		// ordinary Helm work kube-belay's own prompts reach that count
		// within one command, and "stop sending requests" blamed the agent
		// for them. The person sees the count and can press [p].
		if req.Class == classify.Connect && v.By == "" {
			s.Grants.AddDeny(fp, approve.Deny{AskID: a.ID, Note: v.Note, Expires: s.now().Add(ConnectRetryWindow)})
		}
		s.deny(w, p, audit.Verdict{Action: "deny", By: verdictBy(v), Reason: v.Note, WaitMs: s.since(p)}, text)
		return
	}
	if v.Rest && req.Class == classify.Write && req.Namespace != "" && consequence.MaxSeverity(p.findings).Rank() < consequence.High.Rank() {
		s.Grants.AddRest(batch, a.ID, req.Namespace)
	}
	s.helmApproved(p, a.ID)
	if req.Class == classify.Connect {
		// kubectl tries exec and port-forward over WebSocket first and falls
		// back to SPDY with the same URL when the server does not take it.
		// One yes covers that identical retry for a short while.
		s.Grants.AddOneShot(approve.OneShot{AskID: a.ID, Fingerprint: fp, Expires: s.now().Add(ConnectRetryWindow)})
	}
	// The person saw what the dry run said. If what the write does changed
	// while they read the prompt (not merely the resourceVersion: a
	// controller writing .status moves it all the time, M1 of the round-1
	// review), what they approved is no longer what would happen.
	if p.sim != nil && p.sim.Err == nil {
		p2 := &request{id: p.id, r: p.r, req: p.req, started: p.started}
		s.simulate(p2)
		if why := whatChanged(p, p2); why != "" {
			s.logRequest(p, &audit.Verdict{Action: "re-ask", By: "kube-belay", Reason: why}, 0, "")
			s.handle(w, p2, fmt.Sprintf("you approved it, but %s while you were reading", why))
			return
		}
	}
	s.forward(w, p, audit.Verdict{Action: "allow", By: "person", WaitMs: s.since(p)},
		[]string{message.ApprovedWarning(a.ID, v.At.Format("15:04:05"))})
}

// countAsk records one more ask and returns how many asks this agent
// raised in the last FloodWindow when that is more than FloodAsks (0
// otherwise). "This agent" is everything using this session's kubeconfig.
func (s *Server) countAsk() int {
	s.floodMu.Lock()
	defer s.floodMu.Unlock()
	now := s.now()
	keep := s.asks[:0]
	for _, t := range s.asks {
		if now.Sub(t) < approve.FloodWindow {
			keep = append(keep, t)
		}
	}
	s.asks = append(keep, now)
	if n := len(s.asks); n > approve.FloodAsks {
		return n
	}
	return 0
}

// pause starts (or extends) a pause of PauseFor and returns its end.
func (s *Server) pause() string {
	s.floodMu.Lock()
	defer s.floodMu.Unlock()
	s.pausedUntil = s.now().Add(approve.PauseFor)
	until := s.pausedUntil.Format("15:04:05")
	s.printf("%s  PAUSED the agent until %s: requests that would ask you are refused, and the agent is told to stop. It ends by itself then; there is no key to end it sooner (stop and start kube-belay serve for that). Grants you gave before ([r], a Helm release, a late yes) still let their requests through.", s.clock(), until)
	return until
}

// paused reports whether the person paused the agent, and until when.
func (s *Server) paused() (string, bool) {
	s.floodMu.Lock()
	defer s.floodMu.Unlock()
	if s.now().Before(s.pausedUntil) {
		return s.pausedUntil.Format("15:04:05"), true
	}
	return "", false
}

// createName is the name a create makes. With generateName the dry run's
// name is not the one the real write gets, so the generated part is shown
// as "…" (R2-L3 of the round-2 review); a `names: [x-*]` rule still
// matches it.
func createName(after map[string]any) string {
	if gen := kobj.Str(after, "metadata", "generateName"); gen != "" && strings.HasPrefix(kobj.Name(after), gen) {
		return gen + "…"
	}
	return kobj.Name(after)
}

func (s *Server) since(p *request) int64 { return s.now().Sub(p.started).Milliseconds() }

// reviewed is a digest of what the person was shown about a write: the
// dry-run state, the changed fields with their whole values (not the
// 80-character display, R2-M6 of the round-2 review), the facts of a new
// object and the findings. Two simulations with the same digest do the
// same thing as far as the person could tell.
func reviewed(p *request) string {
	if p.sim == nil {
		return ""
	}
	h := sha256.New()
	fmt.Fprintf(h, "state=%s\x00", p.sim.State())
	if p.sim.Rejected != nil {
		fmt.Fprintf(h, "rejected=%d\x00", p.sim.Rejected.Code)
	}
	for _, c := range p.changes {
		fmt.Fprintf(h, "c=%s\x00%s\x00%s\x00", c.Path, c.OldFull, c.NewFull)
	}
	if p.sim.Before == nil {
		for _, f := range approve.Facts(p.sim.After) {
			fmt.Fprintf(h, "fact=%s\x00", f)
		}
	}
	for _, f := range p.findings {
		msg := f.Message
		if f.ID == "KB152" {
			msg = "" // the error text of an unknown dry run varies
		}
		fmt.Fprintf(h, "f=%s\x00%s\x00%s\x00", f.ID, f.Severity, msg)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// whatChanged compares two simulations of the same request in words (""
// when they agree).
func whatChanged(a, b *request) string {
	if reviewed(a) == reviewed(b) {
		return ""
	}
	switch {
	case a.sim.State() != b.sim.State():
		return "the dry run now says " + b.sim.State()
	case a.sim.Before != nil && b.sim.Before == nil:
		return "the object was deleted"
	case a.sim.Before == nil && b.sim.Before != nil:
		return "the object was created by someone else"
	case len(a.changes) != len(b.changes) || fmt.Sprint(a.changes) != fmt.Sprint(b.changes):
		return "the fields it changes are different now"
	}
	return "its consequences are different now"
}

// late stores a person's answer that came after the request stopped
// waiting.
func (s *Server) late(a *approve.Ask, v approve.Verdict) {
	verdict := &audit.Verdict{Action: "deny", By: verdictBy(v), Reason: v.Note}
	if v.Pause {
		s.pause()
	}
	if v.Action == policy.Allow {
		s.Grants.AddOneShot(approve.OneShot{AskID: a.ID, Fingerprint: a.Fingerprint, Reviewed: a.Reviewed})
		verdict = &audit.Verdict{Action: "allow", By: "person", Grant: "one-shot, for the exact retry"}
	}
	s.logEvent(audit.Event{Event: "decision", Req: a.ID, Context: a.Target.Context, Method: a.Req.Method, Path: a.Req.Path,
		Target: a.Req.Target(), BodySHA256: a.Req.BodySHA256, Verdict: verdict, Note: "answered after the request stopped waiting"})
}

func (s *Server) simulate(p *request) {
	ctx, cancel := context.WithTimeout(p.r.Context(), 15*time.Second)
	defer cancel()
	req := p.req
	// At most SimLimit dry runs and blast walks at a time: a flood of
	// writes must not become a flood of LISTs with the person's
	// credentials (M6).
	select {
	case s.simSem <- struct{}{}:
		defer func() { <-s.simSem }()
	case <-ctx.Done():
		p.sim = &simulate.Simulation{Err: fmt.Errorf("waiting for a free dry-run slot: %w", ctx.Err())}
		p.findings = consequence.Evaluate(&consequence.Input{Req: req, Sim: p.sim}, s.consequenceConfig())
		return
	}
	if req.Aggregated != "" {
		// An aggregated API server is free to ignore dryRun (H7): its "dry
		// run" could act. kube-belay does not send one.
		p.sim = &simulate.Simulation{Err: fmt.Errorf("served by an aggregated API (%s), whose dry run kube-belay does not trust, so it sent none", req.Aggregated), Untrusted: true}
		p.findings = consequence.Evaluate(&consequence.Input{Req: req, Sim: p.sim}, s.consequenceConfig())
		return
	}
	p.sim = s.Sim.Simulate(ctx, req)
	if req.Subresource == "scale" && p.sim.After != nil {
		// Scale.spec.replicas is omitted when 0.
		if spec, ok := p.sim.After["spec"].(map[string]any); ok {
			if _, set := spec["replicas"]; !set {
				spec["replicas"] = float64(0)
			}
		} else {
			p.sim.After["spec"] = map[string]any{"replicas": float64(0)}
		}
	}
	in := &consequence.Input{Req: req, Sim: p.sim}
	p.in = in
	if p.sim.After != nil && p.sim.Rejected == nil {
		switch {
		case req.IsEviction():
			// An eviction deletes the pod (when its PodDisruptionBudgets
			// allow it, which the dry run just checked): what deleting that
			// pod takes with it, as for `kubectl delete pod`.
			if p.sim.Err == nil && p.sim.Before != nil {
				del := *req
				del.Verb, del.Subresource, del.Body = "delete", "", nil
				del.Path = "/api/" + req.Version + "/namespaces/" + req.Namespace + "/pods/" + req.Name
				p.blast = s.Blast.ForDelete(ctx, &del, &simulate.Simulation{Before: p.sim.Before, After: p.sim.Before})
				in.Blast = p.blast
			}
		case req.Verb == "delete" || req.Verb == "deletecollection":
			if p.sim.Err == nil {
				p.blast = s.Blast.ForDelete(ctx, req, p.sim)
				in.Blast = p.blast
			}
			if p.sim.Err == nil && req.Verb == "delete" && req.Subresource == "" && req.GroupResource() == "policy/poddisruptionbudgets" && p.sim.Before != nil {
				in.Selected = s.Blast.PodsSelected(ctx, req.Namespace, kobj.Map(p.sim.Before, "spec", "selector"))
			}
		default:
			if req.GroupResource() == "services" && req.Subresource == "" && p.sim.Before != nil {
				in.Service = s.Blast.ForService(ctx, p.sim.Before, p.sim.After)
			}
			if p.sim.Before != nil && (req.Subresource == "" || req.Subresource == "scale") {
				p.changes = consequence.Diff(p.sim.Before, p.sim.After)
				if len(p.changes) == 0 && req.Subresource == "" {
					p.changes = consequence.HiddenChanges(p.sim.Before, p.sim.After)
					if len(p.changes) == 0 && !consequence.SameStored(p.sim.Before, p.sim.After) {
						p.changes = []consequence.Change{{Path: "metadata.managedFields", Old: "the fields each manager owns", New: "changed", NewFull: "managedFields"}}
					}
				}
			}
			if req.Resource == "rolebindings" || req.Resource == "clusterrolebindings" {
				in.BoundRole, in.BoundRoleErr = s.boundRole(ctx, p.sim.After)
			}
			s.liveFacts(ctx, p, in)
		}
	}
	p.findings = consequence.Evaluate(in, s.consequenceConfig())
}

func (s *Server) consequenceConfig() consequence.Config {
	return consequence.Config{Disable: s.Policy().Consequences.Disable, Thresholds: s.Policy().Consequences.Thresholds}
}

// boundRole reads the role a binding refers to (nil, nil when it does not
// exist).
func (s *Server) boundRole(ctx context.Context, binding map[string]any) (map[string]any, error) {
	name := kobj.Str(binding, "roleRef", "name")
	if name == "" {
		return nil, nil
	}
	var ri dynamic.ResourceInterface
	switch kobj.Str(binding, "roleRef", "kind") {
	case "ClusterRole":
		ri = s.Up.Dynamic.Resource(schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"})
	case "Role":
		ri = s.Up.Dynamic.Resource(schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}).Namespace(kobj.Namespace(binding))
	default:
		return nil, nil
	}
	o, err := ri.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return o.Object, nil
}

func (s *Server) answerRejected(w http.ResponseWriter, p *request) {
	rej := p.sim.Rejected
	if rej.Code == http.StatusTooManyRequests {
		// An eviction a PodDisruptionBudget does not allow now. kube-belay
		// never answers 429 (client-go retries it by itself, A7): the agent
		// gets a 403 that names the budget.
		why := rejectionWhy(rej)
		addWarnings(w.Header(), nil, p.findings, consequence.Warn)
		writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, message.EvictionRefused(p.id, p.req, why), p.req)
		s.printf("%s  %-6s REFUSED BY API SERVER %s %s %s", s.clock(), short(p.req.Class), p.id, p.req.Action(), consequence.SafeText(p.req.Target(), 100))
		s.printf("            a PodDisruptionBudget does not allow this eviction now: %s", consequence.SafeText(why, 300))
		s.logRequest(p, &audit.Verdict{Action: "rejected-by-server", By: "api-server", Reason: consequence.SafeText("HTTP 429, answered 403: "+why, 300)}, http.StatusForbidden, "")
		return
	}
	h := w.Header()
	addWarnings(h, []string{message.ServerRejectedWarning(p.id)}, p.findings, consequence.Warn)
	ct := rej.ContentType
	if ct == "" {
		ct = "application/json"
	}
	h.Set("Content-Type", ct)
	w.WriteHeader(rej.Code)
	_, _ = w.Write(rej.Body)
	s.printf("%s  %-6s REFUSED BY API SERVER %s %s %s", s.clock(), short(p.req.Class), p.id, p.req.Action(), consequence.SafeText(p.req.Target(), 100))
	s.logRequest(p, &audit.Verdict{Action: "rejected-by-server", By: "api-server", Reason: consequence.SafeText(rej.Message, 300)}, rej.Code, "")
}

// rejectionWhy is the API server's message with the causes it gives (a
// PodDisruptionBudget names itself in one).
func rejectionWhy(rej *simulate.Rejection) string {
	why := rej.Message
	if rej.Status != nil && rej.Status.Details != nil {
		for _, c := range rej.Status.Details.Causes {
			if c.Message != "" && !strings.Contains(why, c.Message) {
				why += " " + c.Message
			}
		}
	}
	return why
}

func (s *Server) deny(w http.ResponseWriter, p *request, v audit.Verdict, text string) {
	s.watchRefused(p, v.Action == "deny" && (v.By == "person" || v.By == "policy"))
	status := http.StatusForbidden
	addWarnings(w.Header(), nil, p.findings, consequence.Warn)
	writeStatus(w, status, metav1.StatusReasonForbidden, text, p.req)
	label := "DENIED"
	switch {
	case v.By == "person":
		label = "REJECTED"
	case v.Action == "held":
		label = "HELD→403"
	}
	s.printf("%s  %-6s %-8s %s %s %s", s.clock(), short(p.req.Class), label, p.id, p.req.Action(), consequence.SafeText(p.req.Target(), 100))
	if v.By == "policy" {
		// A rule refused it without asking: say which, and why, so the most
		// dangerous request of the day is not one grey line.
		why := "rule " + consequence.SafeText(p.decision.Rule, 80)
		if p.decision.Message != "" {
			why += ": " + consequence.SafeText(p.decision.Message, 160)
		}
		s.printf("            %s", why)
		for _, f := range p.findings {
			if f.Severity.Rank() >= consequence.High.Rank() {
				s.printf("            %s %s", f.ID, consequence.SafeText(f.Message, 200))
			}
		}
	}
	s.logRequest(p, &v, status, "")
}

// forward sends the buffered request upstream. For writes these are the
// exact bytes that were dry-run and shown to the person.
func (s *Server) forward(w http.ResponseWriter, p *request, v audit.Verdict, warnings []string) {
	r := p.r
	req := p.req
	if s.preview != nil {
		switch req.Class {
		case classify.Read, classify.Discovery, classify.DryRun, classify.Review, classify.SensitiveRead:
		default:
			// Never reached (previewed does not forward these); kept so that
			// a later change cannot make preview send a write.
			writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, message.PreviewRefused(p.id, req), req)
			return
		}
	}
	if req.Class == classify.Write || len(warnings) > 0 {
		addWarnings(w.Header(), warnings, p.findings, consequence.Info)
	}
	out := r.Clone(r.Context())
	if req.Body != nil {
		out.Body = io.NopCloser(bytes.NewReader(req.Body))
		out.ContentLength = int64(len(req.Body))
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(req.Body)), nil }
	}
	px := s.proxyFor(r)
	if p.helm != nil {
		if isUpgrade(r) {
			s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "a protocol upgrade on Secrets"}, message.SecretAnswerWithheld("a streamed answer"))
			return
		}
		px = s.helmSafe
		out = out.WithContext(context.WithValue(out.Context(), helmCtxKey{}, *p.helm))
		out.Header.Set("Accept", "application/json")
		out.Header.Del("Accept-Encoding")
	} else if hidesSecretValues(req) || p.hide {
		if isUpgrade(r) {
			// A stream cannot be checked for values.
			s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "a protocol upgrade on Secrets"}, message.SecretAnswerWithheld("a streamed answer"))
			return
		}
		px = s.secretSafe
		out.Header.Set("Accept", "application/json")
		out.Header.Del("Accept-Encoding")
	}
	interesting := req.Class != classify.Discovery && req.Class != classify.Review
	if req.Class == classify.Read || req.Class == classify.Discovery || req.Class == classify.Review || req.Class == classify.DryRun {
		switch {
		case !interesting:
		case req.Class == classify.Read && !s.showReads.Load():
			s.hiddenRead()
		default:
			s.printf("%s  %-6s pass   %s %s", s.clock(), short(req.Class), r.Method, consequence.SafeText(req.Target(), 100))
		}
		s.logRequest(p, &v, 0, "")
		px.ServeHTTP(w, out)
		return
	}
	if req.Class == classify.Write {
		s.through(p)
	}
	rec := &statusRecorder{ResponseWriter: w}
	if v.By == "quiet" {
		// Counted, not printed one by one (see quiet.go); in the log with
		// its shape.
		s.logRequest(p, &v, 0, "")
		s.countQuiet(p, v.Reason)
		px.ServeHTTP(rec, out)
		s.logEvent(audit.Event{Event: "response", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
			BodySHA256: req.BodySHA256, Status: rec.code()})
		return
	}
	label := "pass"
	switch v.By {
	case "person":
		label = "APPROVED"
	case "grant":
		label = "GRANT"
		if strings.HasPrefix(v.Grant, "helm") {
			label = "HELM"
		}
	case "kube-belay":
		label = "NO-OP"
		if req.Class == classify.SensitiveRead {
			label = "pass"
		}
	}
	suffix := ""
	switch {
	case v.By == "kube-belay":
		suffix = ": " + v.Reason
	case v.By == "grant" && strings.HasPrefix(v.Grant, "the rest of"):
		suffix = ": " + v.Grant
	case v.By == "grant" && strings.HasPrefix(v.Grant, "helm"):
		suffix = ": a record of this client's Helm, status only, covered by your yes to the " + v.Grant
	}
	if v.By != "observe" {
		s.printf("%s  %-6s %-8s %s %s %s%s", s.clock(), short(req.Class), label, p.id, req.Action(), consequence.SafeText(req.Target(), 100), suffix)
	}
	s.logRequest(p, &v, 0, "")
	px.ServeHTTP(rec, out)
	s.logEvent(audit.Event{Event: "response", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
		BodySHA256: req.BodySHA256, Status: rec.code()})
}

func (s *Server) proxyFor(r *http.Request) *httputil.ReverseProxy {
	if isUpgrade(r) {
		return s.upgrades
	}
	return s.normal
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) code() int {
	if r.status == 0 {
		return http.StatusSwitchingProtocols // hijacked by an upgrade
	}
	return r.status
}

// Unwrap lets http.ResponseController find Flush and Hijack.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Flush passes through for streaming.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ---- output -----------------------------------------------------------------

func short(c classify.Class) string {
	switch c {
	case classify.SensitiveRead:
		return "secret"
	case classify.Discovery:
		return "disc"
	case classify.Impersonation:
		return "imp"
	case classify.Credential:
		return "cred"
	}
	return string(c)
}

func (s *Server) clock() string { return s.now().Format("15:04:05") }

func (s *Server) printf(format string, args ...any) {
	if s.Out != nil {
		s.flushReads() // the reads before this line, counted
		s.flushQuiet() // and the writes that passed quietly
		s.Out.Printf(format, args...)
	}
}

func (s *Server) logEvent(e audit.Event) {
	if s.Log == nil {
		return
	}
	if e.Context == "" {
		e.Context = s.Up.Context
	}
	if err := s.Log.Log(e); err != nil {
		s.printf("kube-belay: writing the log failed: %v", err)
	}
}

func (s *Server) logRequest(p *request, v *audit.Verdict, status int, note string) {
	req := p.req
	e := audit.Event{
		Event: "request", Req: p.id, Context: s.Up.Context, Cluster: s.Up.Server.String(), UA: req.UserAgent, Peer: p.r.RemoteAddr,
		Method: req.Method, Path: req.Path, Query: req.RawQuery, Class: string(req.Class), Verb: req.Verb, Group: req.Group,
		Resource: req.Resource, Sub: req.Subresource, NS: req.Namespace, Name: req.Name, Target: req.Target(),
		BodySHA256: req.BodySHA256, BodyBytes: len(req.Body), ExecCmd: strings.Join(req.ExecCommand, " "),
		Findings: p.findings, Changes: p.changes, Verdict: v, Status: status, Note: note,
		Policy: &audit.PolicyRef{Rule: p.decision.Rule, Action: string(p.decision.Action), File: s.Policy().Source, SHA256: s.Policy().SHA256},
	}
	if req.Class == classify.Discovery || req.Class == classify.Read {
		e.BodySHA256 = ""
	}
	if p.sim != nil {
		e.Sim = &audit.Sim{State: p.sim.State(), BeforeRV: p.sim.BeforeRV, Changes: len(p.changes), Warnings: p.sim.Warnings, Blast: p.blast}
		if p.sim.Err != nil {
			e.Sim.Error = p.sim.Err.Error()
		}
	}
	s.logEvent(e)
}

// addWarnings adds Kubernetes Warning headers: the given texts, then the
// findings at or above min severity. kubectl prints them as "Warning: …".
func addWarnings(h http.Header, texts []string, findings []consequence.Finding, min consequence.Severity) {
	for _, t := range texts {
		h.Add("Warning", warningValue(t))
	}
	for _, f := range findings {
		if f.Severity.Rank() >= min.Rank() {
			h.Add("Warning", warningValue(message.FindingWarning(f)))
		}
	}
}

// warningRe is one RFC 7234 warning: code, agent, "text", optional "date".
var warningRe = regexp.MustCompile(`^\s*(\d{3})\s+(\S+)\s+"((?:[^"\\]|\\.)*)"(?:\s+"[^"]*")?\s*,?`)

// clusterWarnings rewrites the API server's own Warning headers (admission
// webhooks write them freely): each reaches the agent as "cluster says:
// …" with any "kube-belay" in it defused, so only kube-belay's own
// warnings start with "kube-belay:" (R3-L2 of the round-3 review).
func clusterWarnings(resp *http.Response) error {
	vals := resp.Header.Values("Warning")
	if len(vals) == 0 {
		return nil
	}
	resp.Header.Del("Warning")
	for _, v := range vals {
		for v != "" {
			m := warningRe.FindStringSubmatchIndex(v)
			if m == nil {
				resp.Header.Add("Warning", warningValue(message.ClusterWarning(asciiReplacer.Replace(v))))
				break
			}
			text := strings.ReplaceAll(strings.ReplaceAll(v[m[6]:m[7]], `\"`, `"`), `\\`, `\`)
			// Mapped to ASCII before defusing: "kube─belay" became
			// "kube-belay" after Defuse had looked (R4-L2 of the round-4
			// review).
			resp.Header.Add("Warning", warningValue(message.ClusterWarning(asciiReplacer.Replace(text))))
			v = v[m[1]:]
		}
	}
	return nil
}

var asciiReplacer = strings.NewReplacer("→", "->", "…", "...", "─", "-", "✖", "x", "▲", "^", "\"", "'", "\\", "/")

// warningValue formats RFC 7234 warning: 299 - "text", ASCII only.
func warningValue(text string) string {
	text = asciiReplacer.Replace(text)
	var b strings.Builder
	for _, r := range text {
		if r < 0x20 || r > 0x7e {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return `299 - "` + b.String() + `"`
}

// writeStatus answers with a Kubernetes Status object, which every client
// shows as an error message.
func writeStatus(w http.ResponseWriter, code int, reason metav1.StatusReason, msg string, req *classify.Request) {
	st := metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure, Message: msg, Reason: reason, Code: int32(code),
	}
	if req != nil && req.Resource != "" {
		st.Details = &metav1.StatusDetails{Name: req.Name, Group: req.Group, Kind: req.Resource}
	}
	b, _ := json.Marshal(st)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}
