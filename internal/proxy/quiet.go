package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/message"
	"github.com/andronaft/kube-belay/internal/policy"
)

// quietState is quiet mode (serve --policy quiet, on a context the person
// named): a write whose dry run kube-belay recognises as one of four
// changes passes without a prompt (consequence.Quiet). Each is logged with
// its shape, and the serve terminal counts them.
type quietState struct {
	mu    sync.Mutex
	on    bool
	n     int       // passed quietly and not printed yet
	since time.Time // the first of them
	total int       // this session
	what  []string  // the ones not printed yet, for the count line
	timer *time.Timer
	// refused are the requests (fingerprints) a person said no to: the
	// same request never passes quietly afterwards, for QuietNoFor (a
	// write asked because the autoscalers could not be read, refused, and
	// sent again must not pass when the read works).
	refused map[string]time.Time
}

// QuietNoFor is how long a person's no keeps the same request from passing
// quietly.
const QuietNoFor = time.Hour

// QuietShown is how many quiet writes the count line names one by one.
const QuietShown = 5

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

// QuietTotal is how many writes passed quietly in this session.
func (s *Server) QuietTotal() int {
	s.qs.mu.Lock()
	defer s.qs.mu.Unlock()
	return s.qs.total
}

// quietly lets a write through without a prompt when quiet mode is on, the
// policy asks only by its default for writes (a rule of the person's that
// asks still asks), the agent is not paused, and the dry run is one of the
// four quiet changes. Otherwise it records why on p, for the box, and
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
	if s.quietRefused(p.req.Fingerprint(s.Up.Context)) {
		p.quietWhy = "you said no to this same request before"
		return false
	}
	in := p.in
	if in == nil {
		in = &consequence.Input{Req: p.req, Sim: p.sim}
	}
	v := consequence.Quiet(in, p.findings)
	if !v.Pass() {
		p.quietWhy = v.Why
		return false
	}
	s.forward(w, p, audit.Verdict{Action: "allow", By: "quiet", Reason: v.What, Shape: v.Shape},
		[]string{message.QuietWarning(p.id, v.What)})
	return true
}

// countQuiet counts one write that passed quietly; the count is printed
// before the next other line and at the latest ReadsEvery after the first.
func (s *Server) countQuiet(p *request, what string) {
	line := fmt.Sprintf("%s %s %s (%s)", p.id, p.req.Action(), consequence.SafeText(p.req.Target(), 100), consequence.SafeText(what, 120))
	s.qs.mu.Lock()
	if s.qs.n == 0 {
		s.qs.since = s.now()
		if s.Out != nil {
			s.qs.timer = time.AfterFunc(ReadsEvery, s.flushQuiet)
		}
	}
	s.qs.n++
	s.qs.total++
	s.qs.what = append(s.qs.what, line)
	s.qs.mu.Unlock()
}

// flushQuiet prints how many writes passed quietly since when, and which.
func (s *Server) flushQuiet() {
	s.qs.mu.Lock()
	n, since, total, what := s.qs.n, s.qs.since, s.qs.total, s.qs.what
	s.qs.n, s.qs.what = 0, nil
	if s.qs.timer != nil {
		s.qs.timer.Stop()
		s.qs.timer = nil
	}
	s.qs.mu.Unlock()
	if n == 0 || s.Out == nil {
		return
	}
	more := ""
	if len(what) > QuietShown {
		more = fmt.Sprintf(", and %d more (kube-belay log shows each)", len(what)-QuietShown)
		what = what[:QuietShown]
	}
	s.Out.Printf("%s  write  QUIET  %d write(s) passed quietly since %s, %d this session: %s%s", s.clock(), n, since.Format("15:04:05"), total, strings.Join(what, "; "), more)
}

// quietNo remembers that a person said no to a request.
func (s *Server) quietNo(fp string) {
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
	s.qs.refused[fp] = now
}

func (s *Server) quietRefused(fp string) bool {
	s.qs.mu.Lock()
	defer s.qs.mu.Unlock()
	t, ok := s.qs.refused[fp]
	return ok && s.now().Sub(t) <= QuietNoFor
}
