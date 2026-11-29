package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/message"
	"github.com/andronaft/kube-belay/internal/policy"
)

// quietState is quiet mode (serve --policy quiet, on a context the person
// named): a write whose dry run kube-belay recognises as one of three
// changes passes without a prompt (consequence.Quiet). Each is logged with
// its shape and values and printed on its own line.
type quietState struct {
	mu    sync.Mutex
	on    bool
	total int // writes the API server accepted, this session
	// refused are the requests (fingerprints) and objects a person said no
	// to: neither passes quietly afterwards, for QuietNoFor. A write asked
	// for a passing reason and refused must not pass when sent again, nor
	// may another request reach the same object (round 1 of the review:
	// 2 → 5 refused, then 2 → 4 and 4 → 5 passed).
	refused map[string]time.Time
	// scaleBase is the replicas of each Deployment when this session first
	// saw a scale of it: quiet scale ups are bounded against it in all.
	// A change of replicas that is not quiet resets it.
	scaleBase map[string]int64
	// recent are the times of the last quiet writes (QuietFlood).
	recent []time.Time
	// domains are the annotation domains the person named.
	domains []string
	// namespaces are the namespaces the person named for quiet mode.
	namespaces []string
	// inflight are the quiet forwards not finished yet (id → what).
	inflight map[string]string
	// podsAdded are the pods quiet scale ups added (or reserved) this
	// session, across all Deployments.
	podsAdded int64
}

// SetQuietAnnotationDomains sets the domains whose annotation keys may pass
// quietly (serve --quiet-annotation-domain).
func (s *Server) SetQuietAnnotationDomains(d []string) {
	s.qs.mu.Lock()
	s.qs.domains = append([]string(nil), d...)
	s.qs.mu.Unlock()
}

// resetScaleBase lowers a Deployment's base to its new replicas after a
// change of them that did not pass quietly, and never raises it (review
// round 4: approved scale-downs of one, each followed by a quiet ×2, took
// a Deployment from 3 to 36).
func (s *Server) resetScaleBase(p *request) {
	r := p.req
	if r.GroupResource() != "apps/deployments" || p.sim == nil || p.sim.Before == nil || p.sim.After == nil {
		return
	}
	from, ok1 := kobj.Int(p.sim.Before, "spec", "replicas")
	to, ok2 := kobj.Int(p.sim.After, "spec", "replicas")
	if !ok1 || !ok2 || from == to {
		return
	}
	key := r.Namespace + "/" + r.Name
	s.qs.mu.Lock()
	if base, ok := s.qs.scaleBase[key]; ok && to < base {
		s.qs.scaleBase[key] = to
	}
	s.qs.mu.Unlock()
}

// QuietNoFor is how long a person's no keeps the same request, and every
// write to the same object, from passing quietly.
const QuietNoFor = time.Hour

// QuietShowValue is how many characters of an old or new value the serve
// line shows; QuietLogValue is the largest value logged in full (a larger
// one is logged as its sha256 and length).
const (
	QuietShowValue = 400
	QuietLogValue  = 4096
)

// SetQuiet turns quiet mode on or off. serve turns it on only for a
// context the person named with --quiet-context.
func (s *Server) SetQuiet(on bool) {
	s.qs.mu.Lock()
	s.qs.on = on
	s.qs.mu.Unlock()
}

// Quiet reports whether quiet mode is on.
func (s *Server) Quiet() bool {
	s.qs.mu.Lock()
	defer s.qs.mu.Unlock()
	return s.qs.on
}

// ResetQuietSession forgets what quiet mode counted in this session (the
// flood window, the scale bases, the person's noes and the total), as a
// new serve would. The tests use it between cases on one server.
func (s *Server) ResetQuietSession() {
	s.qs.mu.Lock()
	s.qs.recent, s.qs.scaleBase, s.qs.refused, s.qs.total, s.qs.podsAdded = nil, nil, nil, 0, 0
	s.qs.mu.Unlock()
}

// QuietTotal is how many writes passed quietly in this session (and were
// accepted by the API server).
func (s *Server) QuietTotal() int {
	s.qs.mu.Lock()
	defer s.qs.mu.Unlock()
	return s.qs.total
}

// objectKey names the object a request writes, whatever the subresource.
func objectKey(r *classify.Request) string {
	name := r.Name
	if name == "" {
		name = r.CreateName
	}
	return "obj\x00" + r.Group + "\x00" + r.Resource + "\x00" + r.Namespace + "\x00" + name
}

// quietly lets a write through without a prompt when quiet mode is on, the
// policy asks only by its default for writes, the agent is not paused, the
// person has not said no to this request or object, and the dry run is one
// of the quiet changes. Otherwise it records why on p, for the box, and
// returns false.
func (s *Server) quietly(w http.ResponseWriter, p *request) bool {
	if !s.Quiet() || p.req.Class != classify.Write || p.sim == nil {
		return false
	}
	if p.decision.Action != policy.Ask || p.decision.Rule != "default:"+string(classify.Write) {
		p.quietWhy = "a rule asks: " + p.decision.Rule
		return false
	}
	if _, paused := s.paused(); paused {
		p.quietWhy = "you paused the agent"
		return false
	}
	// First on the agent's own bytes: most writes are asked here, and
	// what is asked is shown and sent exactly as the agent sent it.
	if v := s.judgeQuiet(p); !v.Pass() {
		p.quietWhy = v.Why
		return false
	}
	// A candidate: the body kube-belay would send carries the
	// resourceVersion it read, so the API server refuses the write if the
	// object changes after that (review round 3). That body is dry-run and
	// judged again, and it is what is forwarded.
	cond, why := consequence.Condition(p.req.Body, p.sim.BeforeRV)
	if why != "" {
		p.quietWhy = why
		return false
	}
	p2 := &request{id: p.id, r: p.r, req: classify.Classify(p.r, cond), started: p.started, agentBody: p.req.BodySHA256}
	s.aggregated(p2.req)
	s.simulate(p2)
	p2.decision = s.Policy().Decide(s.target(), p2.req, policy.Facts{Simulated: true, Findings: p2.findings, Blast: p2.blast})
	if p2.decision.Action != policy.Ask || p2.decision.Rule != "default:"+string(classify.Write) {
		p.quietWhy = "with kube-belay's resourceVersion precondition, a rule asks: " + p2.decision.Rule
		return false
	}
	v := s.judgeQuiet(p2)
	switch {
	case !v.Pass():
		p.quietWhy = "with kube-belay's resourceVersion precondition: " + v.Why
		return false
	case p2.sim.BeforeRV != p.sim.BeforeRV:
		p.quietWhy = "the object changed while kube-belay looked at it"
		return false
	}
	// Checked after the shape, so the box gives the shape's reason when
	// there is one.
	if s.quietRefused(p.req.Fingerprint(s.Up.Context)) || s.quietRefused(objectKey(p.req)) {
		p.quietWhy = "you said no to a write to this object within the last hour"
		return false
	}
	// A slot of the flood limit is taken here, under the lock, before the
	// write is sent: concurrent writes cannot all pass (review round 3: 60
	// at once all passed a limit counted afterwards).
	if why := s.reserveQuiet(podsAdded(p2)); why != "" {
		p.quietWhy = why
		return false
	}
	s.forwardQuiet(w, p2, v)
	return true
}

// judgeQuiet is consequence.Quiet with what the proxy knows: the scale
// facts and the person's annotation domains.
func (s *Server) judgeQuiet(p *request) consequence.QuietVerdict {
	in := p.in
	if in == nil {
		in = &consequence.Input{Req: p.req, Sim: p.sim}
	}
	s.scaleFacts(p, in)
	s.qs.mu.Lock()
	in.AnnotationDomains = s.qs.domains
	in.QuietNamespaces = s.qs.namespaces
	left := int64(consequence.QuietPodBudget) - s.qs.podsAdded
	s.qs.mu.Unlock()
	in.ScaleBudget = &left
	if p.req.GroupResource() == "apps/deployments" {
		d := p.sim.Before
		if p.req.Subresource == "scale" {
			d = in.ScaleTarget
		}
		in.ReplicaSets, in.ReplicaSetsRead = s.ownedReplicaSets(p, d)
	}
	return consequence.Quiet(in, p.findings)
}

// ownedReplicaSets lists the ReplicaSets of the Deployment's namespace that
// it controls (an ownerReference to its uid); read is false when they could
// not be listed in full.
func (s *Server) ownedReplicaSets(p *request, d map[string]any) (out []map[string]any, read bool) {
	uid := kobj.Str(d, "metadata", "uid")
	if d == nil || uid == "" || s.Up.Dynamic == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(p.r.Context(), s.Blast.BudgetFor())
	defer cancel()
	l, err := s.Up.Dynamic.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}).
		Namespace(p.req.Namespace).List(ctx, metav1.ListOptions{Limit: 500})
	if err != nil || l.GetContinue() != "" {
		return nil, false
	}
	for _, it := range l.Items {
		for _, o := range it.GetOwnerReferences() {
			if string(o.UID) == uid && o.Controller != nil && *o.Controller {
				out = append(out, it.Object)
			}
		}
	}
	return out, true
}

// SetQuietNamespaces sets the namespaces quiet mode applies in (serve
// --quiet-namespace); none means nothing passes quietly.
func (s *Server) SetQuietNamespaces(ns []string) {
	s.qs.mu.Lock()
	s.qs.namespaces = append([]string(nil), ns...)
	s.qs.mu.Unlock()
}

// AddQuietNamespace adds one namespace quiet mode applies in (the tests
// name each namespace they make).
func (s *Server) AddQuietNamespace(ns string) {
	s.qs.mu.Lock()
	s.qs.namespaces = append(s.qs.namespaces, ns)
	s.qs.mu.Unlock()
}

// reserveQuiet takes one of the QuietFlood slots of the last
// QuietFloodWindow. When none is left, quiet mode goes off for the
// session, said loudly once.
func (s *Server) reserveQuiet(pods int64) string {
	flood := fmt.Sprintf("more than %d quiet writes in %s: quiet mode is off for this session", QuietFlood, QuietFloodWindow)
	s.qs.mu.Lock()
	if !s.qs.on {
		s.qs.mu.Unlock()
		return "quiet mode is off for this session"
	}
	if s.qs.podsAdded+pods > consequence.QuietPodBudget {
		// Another write took the pods between the judgement and here.
		s.qs.mu.Unlock()
		return fmt.Sprintf("quiet mode adds at most %d pods a session across all Deployments", consequence.QuietPodBudget)
	}
	now := s.now()
	keep := s.qs.recent[:0]
	for _, t := range s.qs.recent {
		if now.Sub(t) < QuietFloodWindow {
			keep = append(keep, t)
		}
	}
	s.qs.recent = keep
	if len(s.qs.recent) >= QuietFlood {
		s.qs.on = false
		s.qs.mu.Unlock()
		msg := fmt.Sprintf("more than %d quiet writes in %s: quiet mode is OFF for the rest of this session, and every write asks you again. Look at what the agent is doing (kube-belay log --writes).", QuietFlood, QuietFloodWindow)
		s.printf("%s  !!!    %s", s.clock(), msg)
		s.logEvent(audit.Event{Event: "quiet_off", Context: s.Up.Context, Note: msg})
		return flood
	}
	s.qs.recent = append(s.qs.recent, now)
	s.qs.podsAdded += pods // reserved; given back if the API server refuses the write
	s.qs.mu.Unlock()
	return ""
}

// releasePods gives back the pods a quiet scale up reserved when the API
// server refused it, so the session's count is what was added.
func (s *Server) releasePods(n int64) {
	if n <= 0 {
		return
	}
	s.qs.mu.Lock()
	s.qs.podsAdded -= n
	if s.qs.podsAdded < 0 {
		s.qs.podsAdded = 0
	}
	s.qs.mu.Unlock()
}

// podsAdded is how many pods a quiet scale up adds (0 for other shapes).
func podsAdded(p *request) int64 {
	if p.sim == nil || p.req.GroupResource() != "apps/deployments" {
		return 0
	}
	from, ok1 := kobj.Int(p.sim.Before, "spec", "replicas")
	to, ok2 := kobj.Int(p.sim.After, "spec", "replicas")
	if !ok1 || !ok2 || to <= from {
		return 0
	}
	return to - from
}

// scaleFacts gives a scale up of a Deployment what quiet mode bounds it
// by: the replicas this session first saw, and for a write to /scale the
// Deployment itself (its strategy and volumes).
func (s *Server) scaleFacts(p *request, in *consequence.Input) {
	r, sim := p.req, p.sim
	if r.GroupResource() != "apps/deployments" || sim.Before == nil || sim.After == nil {
		return
	}
	from, ok1 := kobj.Int(sim.Before, "spec", "replicas")
	to, ok2 := kobj.Int(sim.After, "spec", "replicas")
	if !ok1 || !ok2 || from == to {
		return
	}
	key := r.Namespace + "/" + r.Name
	s.qs.mu.Lock()
	if s.qs.scaleBase == nil {
		s.qs.scaleBase = map[string]int64{}
	}
	base, seen := s.qs.scaleBase[key]
	if !seen {
		base = from
		s.qs.scaleBase[key] = from
	}
	s.qs.mu.Unlock()
	in.ScaleBase = base
	if r.Subresource == "scale" {
		ctx, cancel := context.WithTimeout(p.r.Context(), s.Blast.BudgetFor())
		defer cancel()
		path := "/apis/apps/" + url.PathEscape(r.Version) + "/namespaces/" + url.PathEscape(r.Namespace) + "/deployments/" + url.PathEscape(r.Name)
		if d, code, err := s.Sim.Get(ctx, path); err == nil && code == http.StatusOK {
			in.ScaleTarget = d
		}
	} else {
		in.ScaleTarget = sim.Before
	}
}

// QuietFlood is how many quiet writes in QuietFloodWindow switch quiet mode
// off for the rest of the session. An agent at ordinary work makes a few
// quiet writes a minute (the 25 everyday actions have 9 in all; a Helm
// upgrade one); every attack of the reviews that needed a race or a loop
// sent tens to thousands. Past this, every write asks again and the person
// sees why.
const (
	QuietFlood       = 20
	QuietFloodWindow = time.Minute
)

// forwardQuiet sends a quiet write and checks what the API server stored
// against the dry run it was let through on. The check is after the fact:
// the write has happened. On any difference it says so loudly in the serve
// terminal, in the log, and to the agent. Whatever happens to the answer,
// the line, the count and the log entry are written (deferred).
func (s *Server) forwardQuiet(w http.ResponseWriter, p *request, v consequence.QuietVerdict) {
	req := p.req
	verdict := audit.Verdict{Action: "allow", By: "quiet", Reason: v.What, Shape: v.Shape, Values: logValues(v.Values), Sent: sentValue(req.Body)}
	s.through(p)
	s.logRequest(p, &verdict, 0, fmt.Sprintf("forwarded the body in verdict.sent (the agent's patch, decoded and encoded again, with metadata.resourceVersion %s added as a precondition; the agent's own body had sha256 %s)", p.sim.BeforeRV, p.agentBody))
	// Once kube-belay decided to send it, the write is sent and its answer
	// read and checked even if the agent goes away (review round 3: a
	// disconnect hid a stored write from the count and the check).
	ctx, cancel := context.WithTimeout(context.WithoutCancel(p.r.Context()), 60*time.Second)
	defer cancel()
	na := &noAnswer{}
	ctx = context.WithValue(ctx, noAnswerKey{}, na)
	s.quietStart(p)
	defer s.quietEnd(p)
	out := p.r.Clone(ctx)
	out.Body = nopBody(req.Body)
	out.ContentLength = int64(len(req.Body))
	out.Header.Set("Accept", "application/json")
	out.Header.Del("Accept-Encoding")
	buf := &bufferedResponse{header: http.Header{}, w: w, limit: QuietAnswerLimit}
	buf.onOverflow = func(h http.Header) {
		addWarnings(h, []string{message.QuietWarning(p.id, v.What), message.QuietMismatchWarning(p.id, "the answer was too large for kube-belay to compare")}, p.findings, consequence.Info)
	}
	mismatch := ""
	defer func() {
		code := buf.code
		if na.err != nil {
			code = -1 // no answer from the API server: kube-belay's own error
		}
		s.quietDone(p, v, code, mismatch, p.r.Context().Err() != nil)
	}()
	s.normal.ServeHTTP(buf, out)
	if na.err != nil && !buf.overflow {
		// kube-belay's own 502: not "nothing has been changed" for a write
		// that was sent.
		writeStatus(w, http.StatusBadGateway, metav1.StatusReasonServiceUnavailable, message.QuietNoAnswer(p.id), req)
		return
	}
	if buf.code == 0 {
		return // the client went away or the API server did not answer; nothing is written to it
	}
	if buf.overflow {
		mismatch = "the API server's answer was larger than " + fmt.Sprint(QuietAnswerLimit>>10) + " KiB, so kube-belay could not compare it"
		return
	}
	var warnings []string
	if buf.code/100 == 2 {
		warnings = append(warnings, message.QuietWarning(p.id, v.What))
		var stored map[string]any
		if err := json.Unmarshal(buf.body.Bytes(), &stored); err != nil {
			mismatch = "kube-belay could not read the API server's answer to compare it"
		} else {
			mismatch = consequence.QuietStoredDiffers(req, p.sim.After, stored)
		}
		if mismatch != "" {
			warnings = append(warnings, message.QuietMismatchWarning(p.id, mismatch))
		}
	}
	h := w.Header()
	for k, vs := range buf.header {
		for _, x := range vs {
			h.Add(k, x)
		}
	}
	addWarnings(h, warnings, p.findings, consequence.Info)
	w.WriteHeader(buf.code)
	_, _ = w.Write(buf.body.Bytes())
}

// QuietAnswerLimit is how much of the API server's answer to a quiet write
// kube-belay keeps to compare; a larger answer is passed on as it comes and
// reported as not compared. (A variable so tests can make it small.)
var QuietAnswerLimit = 2 * MaxBody

// quietDone prints, counts and logs what happened to a quiet write.
func (s *Server) quietDone(p *request, v consequence.QuietVerdict, code int, mismatch string, gone bool) {
	req := p.req
	target := consequence.SafeText(req.Target(), 100)
	what := consequence.SafeText(v.What, 200)
	s.logEvent(audit.Event{Event: "response", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
		BodySHA256: req.BodySHA256, Status: code})
	switch {
	case code == -1:
		s.qs.mu.Lock()
		s.qs.total++
		s.qs.mu.Unlock()
		msg := "no answer from the API server; the write may have been stored; " + s.storedOrNot(p)
		s.printf("%s  !!!    %s %s %s passed quietly (%s), but %s", s.clock(), p.id, req.Action(), target, what, msg)
		s.logEvent(audit.Event{Event: "quiet_unknown", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
			BodySHA256: req.BodySHA256, Note: msg})
		return
	case code == 0:
		s.printf("%s  write  QUIET  %s %s %s: %s; no answer reached the agent (it went away, or the API server did not answer); not counted, the log has it", s.clock(), p.id, req.Action(), target, what)
		return
	case code == http.StatusConflict:
		s.releasePods(podsAdded(p))
		s.printf("%s  write  QUIET  %s %s %s: %s; refused by the API server (changed in between), not counted", s.clock(), p.id, req.Action(), target, what)
		return
	case code >= 400 && code < 500 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests:
		// A refusal of the request itself: nothing was stored.
		s.releasePods(podsAdded(p))
		s.printf("%s  write  QUIET  %s %s %s: %s; the API server refused it (HTTP %d), nothing counted", s.clock(), p.id, req.Action(), target, what, code)
		return
	case code/100 != 2:
		// 5xx, 408, 429, anything else: the write may have been stored
		// (review round 7: a 504 after a ?timeout= with the write stored).
		// Counted, pods kept, and the object is read to tell.
		s.qs.mu.Lock()
		s.qs.total++
		s.qs.mu.Unlock()
		msg := fmt.Sprintf("the API server answered HTTP %d; the write may have been stored; %s", code, s.storedOrNot(p))
		s.printf("%s  !!!    %s %s %s passed quietly (%s), but %s", s.clock(), p.id, req.Action(), target, what, msg)
		s.logEvent(audit.Event{Event: "quiet_unknown", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
			BodySHA256: req.BodySHA256, Status: code, Note: msg})
		return
	}
	s.qs.mu.Lock()
	s.qs.total++
	n := s.qs.total
	s.qs.mu.Unlock()
	if gone {
		what += "; stored, the agent had gone away"
	}
	if v.Shape == consequence.ShapeScaleUp {
		s.qs.mu.Lock()
		what += fmt.Sprintf("; %d of %d pods added quietly this session", s.qs.podsAdded, consequence.QuietPodBudget)
		s.qs.mu.Unlock()
	}
	s.printf("%s  write  QUIET  %s %s %s: %s (quiet write %d this session)", s.clock(), p.id, req.Action(), target, what, n)
	for _, x := range v.Values {
		s.printf("            %s: %s → %s", consequence.SafeText(x.Path, 120), showValue(x.Old, x.Added), showValue(x.New, x.Gone))
	}
	if mismatch != "" {
		s.printf("%s  !!!    %s %s %s passed quietly, but the API server STORED SOMETHING ELSE than the dry run showed, or kube-belay could not tell: %s. It has happened; look at the object.",
			s.clock(), p.id, req.Action(), target, consequence.SafeText(mismatch, 300))
		s.logEvent(audit.Event{Event: "quiet_mismatch", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
			BodySHA256: req.BodySHA256, Status: code, Note: mismatch})
		// The API server did something on the real write the dry run did
		// not show (a webhook that mutates only real writes): no dry run can
		// be trusted for a quiet pass any more this session.
		s.qs.mu.Lock()
		on := s.qs.on
		s.qs.on = false
		s.qs.mu.Unlock()
		if on {
			off := "quiet mode is OFF for the rest of this session: the API server stored something its dry run did not show, so kube-belay no longer judges writes by their dry run without you. Every write asks you again."
			s.printf("%s  !!!    %s", s.clock(), off)
			s.logEvent(audit.Event{Event: "quiet_off", Context: s.Up.Context, Note: off})
		}
	}

}

func showValue(v string, none bool) string {
	if none {
		return "(none)"
	}
	return fmt.Sprintf("%q", consequence.SafeText(v, QuietShowValue))
}

// logValues keeps values whole, a value over QuietLogValue as its sha256
// and length.
func logValues(vs []consequence.QuietValue) []consequence.QuietValue {
	out := make([]consequence.QuietValue, len(vs))
	for i, v := range vs {
		v.Old, v.New = logValue(v.Old), logValue(v.New)
		out[i] = v
	}
	return out
}

// sentValue is a forwarded body for the log: whole up to 64 KiB (a
// Deployment or StatefulSet patch), else its sha256 and length.
func sentValue(b []byte) string {
	if len(b) <= 64<<10 {
		return string(b)
	}
	h := sha256.Sum256(b)
	return fmt.Sprintf("sha256:%s (%d bytes)", hex.EncodeToString(h[:]), len(b))
}

func logValue(s string) string {
	if len(s) <= QuietLogValue {
		return s
	}
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("sha256:%s (%d bytes)", hex.EncodeToString(h[:]), len(s))
}

// bufferedResponse holds an answer until it has been checked. Past limit
// it gives up holding: the headers (with onOverflow's warnings) and what it
// holds go to w, and the rest streams through; the write is never failed.
type bufferedResponse struct {
	header     http.Header
	code       int
	body       bytes.Buffer
	w          http.ResponseWriter
	limit      int
	overflow   bool
	onOverflow func(http.Header)
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(code int) {
	if b.code == 0 {
		b.code = code
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.code == 0 {
		b.code = http.StatusOK
	}
	if b.overflow {
		return b.w.Write(p)
	}
	if b.body.Len()+len(p) <= b.limit {
		return b.body.Write(p)
	}
	b.overflow = true
	h := b.w.Header()
	for k, vs := range b.header {
		for _, x := range vs {
			h.Add(k, x)
		}
	}
	if b.onOverflow != nil && b.code/100 == 2 {
		b.onOverflow(h)
	}
	b.w.WriteHeader(b.code)
	if _, err := b.w.Write(b.body.Bytes()); err != nil {
		return 0, err
	}
	b.body.Reset()
	return b.w.Write(p)
}

// Flush passes a flush on once the answer streams through.
func (b *bufferedResponse) Flush() {
	if f, ok := b.w.(http.Flusher); b.overflow && ok {
		f.Flush()
	}
}

// quietNo remembers that a person said no to a request and its object.
func (s *Server) quietNo(keys ...string) {
	s.qs.mu.Lock()
	defer s.qs.mu.Unlock()
	if s.qs.refused == nil {
		s.qs.refused = map[string]time.Time{}
	}
	now := s.now()
	for k, t := range s.qs.refused {
		if now.Sub(t) > QuietNoFor {
			delete(s.qs.refused, k)
		}
	}
	for _, k := range keys {
		s.qs.refused[k] = now
	}
}

func (s *Server) quietRefused(key string) bool {
	s.qs.mu.Lock()
	defer s.qs.mu.Unlock()
	t, ok := s.qs.refused[key]
	return ok && s.now().Sub(t) <= QuietNoFor
}

func nopBody(b []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(b)) }

// noAnswer marks a quiet forward that got no answer from the API server
// (the reverse proxy's error handler wrote kube-belay's own 502).
type noAnswer struct{ err error }

type noAnswerKey struct{}

// quietStart and quietEnd track quiet forwards in flight, for shutdown.
func (s *Server) quietStart(p *request) {
	s.qs.mu.Lock()
	if s.qs.inflight == nil {
		s.qs.inflight = map[string]string{}
	}
	s.qs.inflight[p.id] = p.req.Action() + " " + p.req.Target()
	s.qs.mu.Unlock()
}

func (s *Server) quietEnd(p *request) {
	s.qs.mu.Lock()
	delete(s.qs.inflight, p.id)
	s.qs.mu.Unlock()
}

// WaitQuiet waits up to d for quiet forwards still in flight (serve calls
// it at shutdown), then prints and logs each one still unfinished: it was
// sent, and kube-belay does not know whether it was stored. It returns
// their number.
func (s *Server) WaitQuiet(d time.Duration) int {
	deadline := time.Now().Add(d)
	for {
		s.qs.mu.Lock()
		n := len(s.qs.inflight)
		left := map[string]string{}
		for k, v := range s.qs.inflight {
			left[k] = v
		}
		s.qs.mu.Unlock()
		if n == 0 {
			return 0
		}
		if time.Now().After(deadline) {
			for id, what := range left {
				msg := "kube-belay stopped while this quiet write was in flight; it may have been stored; look at the object"
				s.printf("%s  !!!    %s %s: %s", s.clock(), id, consequence.SafeText(what, 150), msg)
				s.logEvent(audit.Event{Event: "quiet_unknown", Req: id, Context: s.Up.Context, Target: what, Note: msg})
			}
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// storedOrNot reads the object after a quiet write with an ambiguous answer
// and says whether it was stored: the precondition makes any write the API
// server stored move the resourceVersion from the one in the body.
func (s *Server) storedOrNot(p *request) string {
	r := p.req
	path := "/apis/apps/" + url.PathEscape(r.Version) + "/namespaces/" + url.PathEscape(r.Namespace) + "/" + url.PathEscape(r.Resource) + "/" + url.PathEscape(r.Name)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cur, code, err := s.Sim.Get(ctx, path)
	switch {
	case err != nil || code != http.StatusOK:
		return "kube-belay could not read the object to tell; look at it"
	case kobj.Str(cur, "metadata", "resourceVersion") == p.sim.BeforeRV:
		return "the object is unchanged (resourceVersion " + p.sim.BeforeRV + "): not stored"
	case r.Subresource == "scale":
		want, _ := kobj.Int(p.sim.After, "spec", "replicas")
		if got, ok := kobj.Int(cur, "spec", "replicas"); ok && got == want {
			return fmt.Sprintf("the Deployment now has %d replicas, what the write asked: stored", got)
		}
	case consequence.QuietStoredDiffers(&classify.Request{Group: r.Group, Resource: r.Resource}, p.sim.After, cur) == "":
		return "the object now holds what the dry run showed: stored"
	}
	return "the object changed since (resourceVersion " + kobj.Str(cur, "metadata", "resourceVersion") + "), not to what the dry run showed; look at it"
}
