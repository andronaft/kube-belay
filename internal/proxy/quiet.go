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
	scaleBase map[string]int64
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
	in := p.in
	if in == nil {
		in = &consequence.Input{Req: p.req, Sim: p.sim}
	}
	s.scaleFacts(p, in)
	v := consequence.Quiet(in, p.findings)
	if !v.Pass() {
		p.quietWhy = v.Why
		return false
	}
	// Checked after the shape, so the box gives the shape's reason when
	// there is one.
	if s.quietRefused(p.req.Fingerprint(s.Up.Context)) || s.quietRefused(objectKey(p.req)) {
		p.quietWhy = "you said no to a write to this object within the last hour"
		return false
	}
	s.forwardQuiet(w, p, v)
	return true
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

// forwardQuiet sends a quiet write and checks what the API server stored
// against the dry run it was let through on. The check is after the fact:
// the write has happened. On any difference it says so loudly in the serve
// terminal, in the log, and to the agent.
func (s *Server) forwardQuiet(w http.ResponseWriter, p *request, v consequence.QuietVerdict) {
	req := p.req
	values := logValues(v.Values)
	verdict := audit.Verdict{Action: "allow", By: "quiet", Reason: v.What, Shape: v.Shape, Values: values}
	s.through(p)
	s.logRequest(p, &verdict, 0, "")
	out := p.r.Clone(p.r.Context())
	out.Body = nopBody(req.Body)
	out.ContentLength = int64(len(req.Body))
	out.Header.Set("Accept", "application/json")
	out.Header.Del("Accept-Encoding")
	buf := &bufferedResponse{header: http.Header{}}
	s.normal.ServeHTTP(buf, out)
	code := buf.code
	if code == 0 {
		code = http.StatusOK
	}
	warnings := []string{message.QuietWarning(p.id, v.What)}
	mismatch := ""
	if code/100 == 2 {
		var stored map[string]any
		if err := json.Unmarshal(buf.body.Bytes(), &stored); err != nil {
			mismatch = "kube-belay could not read the API server's answer to compare it"
		} else {
			mismatch = consequence.QuietStoredDiffers(req, p.sim.After, stored)
		}
	}
	if mismatch != "" {
		warnings = append(warnings, message.QuietMismatchWarning(p.id, mismatch))
	}
	h := w.Header()
	for k, vs := range buf.header {
		for _, x := range vs {
			h.Add(k, x)
		}
	}
	addWarnings(h, warnings, p.findings, consequence.Info)
	w.WriteHeader(code)
	_, _ = w.Write(buf.body.Bytes())

	n := 0
	if code/100 == 2 {
		s.qs.mu.Lock()
		s.qs.total++
		n = s.qs.total
		s.qs.mu.Unlock()
	}
	target := consequence.SafeText(req.Target(), 100)
	if code/100 == 2 {
		s.printf("%s  write  QUIET  %s %s %s: %s (quiet write %d this session)", s.clock(), p.id, req.Action(), target, consequence.SafeText(v.What, 200), n)
	} else {
		s.printf("%s  write  QUIET  %s %s %s: %s; the API server answered HTTP %d, nothing counted", s.clock(), p.id, req.Action(), target, consequence.SafeText(v.What, 200), code)
	}
	for _, x := range v.Values {
		s.printf("            %s: %s → %s", consequence.SafeText(x.Path, 120), showValue(x.Old, x.Added), showValue(x.New, x.Gone))
	}
	s.logEvent(audit.Event{Event: "response", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
		BodySHA256: req.BodySHA256, Status: code})
	if mismatch != "" {
		s.printf("%s  !!!    %s %s %s passed quietly, but the API server STORED SOMETHING ELSE than the dry run showed: %s. It has happened; look at the object.",
			s.clock(), p.id, req.Action(), target, consequence.SafeText(mismatch, 300))
		s.logEvent(audit.Event{Event: "quiet_mismatch", Req: p.id, Context: s.Up.Context, Method: req.Method, Path: req.Path, Target: req.Target(),
			BodySHA256: req.BodySHA256, Status: code, Note: mismatch})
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

func logValue(s string) string {
	if len(s) <= QuietLogValue {
		return s
	}
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("sha256:%s (%d bytes)", hex.EncodeToString(h[:]), len(s))
}

// bufferedResponse holds an answer until it has been checked.
type bufferedResponse struct {
	header http.Header
	code   int
	body   bytes.Buffer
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
	if b.body.Len()+len(p) > 2*MaxBody {
		return 0, fmt.Errorf("answer too large")
	}
	return b.body.Write(p)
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
