// Package proxy is the HTTP handler between the agent and the API server:
// authenticate the session token, classify, simulate writes, evaluate the
// consequence rules and the policy, wait for a person when asked, then
// forward the exact buffered bytes or refuse with a Kubernetes Status.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/message"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/simulate"
	"github.com/andronaft/kube-belay/internal/upstream"
)

// ConnectRetryWindow is how long a yes to exec or port-forward also covers
// the client's identical protocol-fallback retry.
const ConnectRetryWindow = 30 * time.Second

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
}

// New wires a server. Call it once, then use it as an http.Handler.
func New(up *upstream.Upstream, sess *session.Session, pol *policy.Policy, q *approve.Queue, log Logger, out Printer) *Server {
	s := &Server{
		Up: up, Session: sess, Queue: q, Grants: approve.NewGrants(), Log: log, Out: out,
		Sim:   &simulate.Simulator{Client: up.Client, Base: up.Server},
		Blast: &blast.Calculator{Dynamic: up.Dynamic, Discovery: up.Discovery, Budget: pol.BlastBudget.Duration},
		Now:   time.Now,
	}
	s.SetPolicy(pol)
	s.normal = s.reverseProxy(up.Transport)
	s.upgrades = s.reverseProxy(up.Upgrade)
	q.OnLate = s.late
	return s
}

// SetPolicy replaces the policy and its hold time. serve sets it once; the
// tests change it between cases while other requests may still run.
func (s *Server) SetPolicy(p *policy.Policy) {
	s.pol.Store(p)
	s.SetHold(p.HoldTimeout.Duration)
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
		Transport:     rt,
		FlushInterval: -1,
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
			writeStatus(w, http.StatusBadGateway, metav1.StatusReasonServiceUnavailable, message.Upstream(err), nil)
		},
	}
}

func isUpgrade(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") && r.Header.Get("Upgrade") != ""
}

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
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.Session.CheckToken(r.Header.Get("Authorization")) {
		s.logEvent(audit.Event{Event: "request", Method: r.Method, Path: r.URL.Path, UA: r.UserAgent(), Peer: r.RemoteAddr,
			Verdict: &audit.Verdict{Action: "deny", By: "kube-belay", Reason: "no valid session token"}, Status: http.StatusUnauthorized})
		writeStatus(w, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, message.Unauthorized(), nil)
		return
	}
	var body []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead && !isUpgrade(r) {
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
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
	s.handle(w, p, "")
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// handle decides and acts. repeat is set when the request is asked again.
func (s *Server) handle(w http.ResponseWriter, p *request, repeat string) {
	req := p.req
	t := s.target()
	simulated := req.Class == classify.Write
	if simulated {
		s.simulate(p)
	}
	p.decision = s.Policy().Decide(t, req, policy.Facts{Simulated: simulated, Findings: p.findings, Blast: p.blast})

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

	// Ask. A late approval of this exact request may already be waiting.
	if g, ok := s.Grants.TakeOneShot(req.Fingerprint(t.Context)); ok {
		if changed, why := s.objectChanged(p, g.BeforeRV, g.Existed); !changed {
			s.forward(w, p, audit.Verdict{Action: "allow", By: "grant", Grant: "one-shot from " + g.AskID}, []string{message.ApprovedWarning(g.AskID, "")})
			return
		} else {
			repeat = fmt.Sprintf("a person approved %s, but %s since then", g.AskID, why)
		}
	}
	if req.Class == classify.Write && consequence.MaxSeverity(p.findings).Rank() < consequence.Critical.Rank() && s.Grants.Similar(approve.SimilarKey(t, req)) {
		s.forward(w, p, audit.Verdict{Action: "allow", By: "grant", Grant: "similar (10 min)"}, nil)
		return
	}

	a := approve.NewAsk(p.id)
	a.Req, a.Target, a.Peer, a.Sim, a.Blast, a.Findings, a.Changes, a.Decision, a.Repeat =
		req, t, p.r.RemoteAddr, p.sim, p.blast, p.findings, p.changes, p.decision, repeat
	s.printf("%s  %-6s HOLD   %s %s %s", s.clock(), short(req.Class), p.id, req.Action(), consequence.SafeText(req.Target(), 100))
	s.logRequest(p, &audit.Verdict{Action: "held", By: "kube-belay"}, 0, "waiting for a person")
	s.Queue.Submit(a)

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
			s.printf("%s  %-6s WAITING %s: the agent was told to wait; your answer still counts for an exact retry", s.clock(), short(req.Class), p.id)
			s.deny(w, p, audit.Verdict{Action: "held", By: "kube-belay", Reason: "hold time ran out", WaitMs: s.since(p)}, message.Held(p.id, req, p.decision))
			return
		}
	case <-p.r.Context().Done():
		if _, ok := s.Queue.Detach(a); !ok {
			s.logRequest(p, &audit.Verdict{Action: "held", By: "kube-belay", Reason: "the client stopped waiting", WaitMs: s.since(p)}, 0, "")
			return
		}
		return
	}
	if v.Action != policy.Allow {
		s.deny(w, p, audit.Verdict{Action: "deny", By: "person", Reason: v.Note, WaitMs: s.since(p)}, message.Rejected(p.id, req, v.Note))
		return
	}
	if v.Similar {
		s.Grants.AddSimilar(approve.SimilarKey(t, req))
	}
	if req.Class == classify.Connect {
		// kubectl tries exec and port-forward over WebSocket first and falls
		// back to SPDY with the same URL when the server does not take it.
		// One yes covers that identical retry for a short while.
		s.Grants.AddOneShot(approve.OneShot{AskID: p.id, Fingerprint: req.Fingerprint(t.Context), Expires: s.now().Add(ConnectRetryWindow)})
	}
	// The person saw the object at BeforeRV. If it moved while they read
	// the prompt, what they approved is no longer what would happen.
	if p.sim != nil && p.sim.Err == nil {
		if changed, why := s.objectChanged(p, p.sim.BeforeRV, p.sim.Before != nil); changed {
			s.logRequest(p, &audit.Verdict{Action: "re-ask", By: "kube-belay", Reason: why}, 0, "")
			p2 := &request{id: p.id, r: p.r, req: p.req, started: p.started}
			s.handle(w, p2, fmt.Sprintf("you approved it, but %s while you were reading", why))
			return
		}
	}
	s.forward(w, p, audit.Verdict{Action: "allow", By: "person", WaitMs: s.since(p)},
		[]string{message.ApprovedWarning(p.id, v.At.Format("15:04:05"))})
}

func (s *Server) since(p *request) int64 { return s.now().Sub(p.started).Milliseconds() }

// objectChanged compares the object now with what the person saw.
func (s *Server) objectChanged(p *request, rv string, existed bool) (bool, string) {
	if p.req.Class != classify.Write {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cur, exists, err := s.Sim.CurrentResourceVersion(ctx, p.req)
	switch {
	case err != nil:
		return true, "kube-belay could not re-read the object (" + consequence.SafeText(err.Error(), 100) + ")"
	case exists != existed && existed:
		return true, "the object was deleted"
	case exists != existed:
		return true, "the object was created by someone else"
	case cur != rv:
		return true, fmt.Sprintf("the object changed (resourceVersion %s → %s)", rv, cur)
	}
	return false, ""
}

// late stores a person's yes that came after the request stopped waiting.
func (s *Server) late(a *approve.Ask, v approve.Verdict) {
	verdict := &audit.Verdict{Action: "deny", By: "person", Reason: v.Note}
	if v.Action == policy.Allow {
		rv, existed := "", false
		if a.Sim != nil {
			rv, existed = a.Sim.BeforeRV, a.Sim.Before != nil
		}
		s.Grants.AddOneShot(approve.OneShot{AskID: a.ID, Fingerprint: a.Req.Fingerprint(a.Target.Context), BeforeRV: rv, Existed: existed})
		if v.Similar {
			s.Grants.AddSimilar(approve.SimilarKey(a.Target, a.Req))
		}
		verdict = &audit.Verdict{Action: "allow", By: "person", Grant: "one-shot, for the exact retry"}
	}
	s.logEvent(audit.Event{Event: "decision", Req: a.ID, Context: a.Target.Context, Method: a.Req.Method, Path: a.Req.Path,
		Target: a.Req.Target(), BodySHA256: a.Req.BodySHA256, Verdict: verdict, Note: "answered after the request stopped waiting"})
}

func (s *Server) simulate(p *request) {
	ctx, cancel := context.WithTimeout(p.r.Context(), 15*time.Second)
	defer cancel()
	req := p.req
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
	if p.sim.Err == nil && p.sim.Rejected == nil {
		switch req.Verb {
		case "delete", "deletecollection":
			p.blast = s.Blast.ForDelete(ctx, req, p.sim)
			in.Blast = p.blast
		default:
			if req.GroupResource() == "services" && req.Subresource == "" && p.sim.Before != nil {
				in.Service = s.Blast.ForService(ctx, p.sim.Before, p.sim.After)
			}
			if req.Subresource == "" || req.Subresource == "scale" {
				p.changes = consequence.Diff(p.sim.Before, p.sim.After)
				if p.sim.Before == nil {
					p.changes = nil // a create: the whole object is new
				}
			}
		}
	}
	p.findings = consequence.Evaluate(in, consequence.Config{
		Disable: s.Policy().Consequences.Disable, Thresholds: s.Policy().Consequences.Thresholds,
	})
}

func (s *Server) answerRejected(w http.ResponseWriter, p *request) {
	rej := p.sim.Rejected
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

func (s *Server) deny(w http.ResponseWriter, p *request, v audit.Verdict, text string) {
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
	s.logRequest(p, &v, status, "")
}

// forward sends the buffered request upstream. For writes these are the
// exact bytes that were dry-run and shown to the person.
func (s *Server) forward(w http.ResponseWriter, p *request, v audit.Verdict, warnings []string) {
	r := p.r
	req := p.req
	if req.Class == classify.Write || len(warnings) > 0 {
		addWarnings(w.Header(), warnings, p.findings, consequence.Info)
	}
	out := r.Clone(r.Context())
	if req.Body != nil {
		out.Body = io.NopCloser(bytes.NewReader(req.Body))
		out.ContentLength = int64(len(req.Body))
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(req.Body)), nil }
	}
	interesting := req.Class != classify.Discovery && req.Class != classify.Review
	if req.Class == classify.Read || req.Class == classify.Discovery || req.Class == classify.Review || req.Class == classify.DryRun {
		if interesting {
			s.printf("%s  %-6s pass   %s %s", s.clock(), short(req.Class), r.Method, consequence.SafeText(req.Target(), 100))
		}
		s.logRequest(p, &v, 0, "")
		s.proxyFor(r).ServeHTTP(w, out)
		return
	}
	rec := &statusRecorder{ResponseWriter: w}
	label := "pass"
	switch v.By {
	case "person":
		label = "APPROVED"
	case "grant":
		label = "GRANT"
	}
	s.printf("%s  %-6s %-8s %s %s %s", s.clock(), short(req.Class), label, p.id, req.Action(), consequence.SafeText(req.Target(), 100))
	s.logRequest(p, &v, 0, "")
	s.proxyFor(r).ServeHTTP(rec, out)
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
