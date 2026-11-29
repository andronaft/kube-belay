package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Summary is what happened in one serve session, from its log.
type Summary struct {
	Session    string
	Requests   int // not counting discovery
	Passed     int // without asking: reads, the agent's own dry runs, no-ops, names-only Secret lists, allow rules
	Asked      int // shown to the person
	Approved   int
	Rejected   int
	TimedOut   int // the hold ran out and nobody answered
	GaveUp     int // the agent stopped waiting
	Covered    int // passed on an earlier yes: a Helm release, a late yes
	Quiet      int // passed in quiet mode, one of its four recognised changes
	Denied     int // by a rule or by kube-belay, nobody asked
	Refused    int // by the API server's dry run
	Stopped    int // refused because serve was stopped
	OutOfBand  []string
	PolicyEdit int
}

// Summarize builds one Summary per session, in the order sessions start.
func Summarize(events []audit.Event) []*Summary {
	type req struct {
		asked bool
		class string
		last  audit.Event
	}
	bySession := map[string]*Summary{}
	var order []string
	reqs := map[string]*req{}
	var reqOrder []string
	get := func(id string) *Summary {
		s, ok := bySession[id]
		if !ok {
			s = &Summary{Session: id}
			bySession[id] = s
			order = append(order, id)
		}
		return s
	}
	for _, e := range events {
		s := get(e.Session)
		switch e.Event {
		case "out_of_band":
			ts, _ := time.Parse("2006-01-02T15:04:05.000Z", e.TS)
			s.OutOfBand = append(s.OutOfBand, ts.Local().Format("15:04:05")+" "+e.Note)
			continue
		case "policy_changed":
			s.PolicyEdit++
			continue
		case "request", "decision":
		default:
			continue
		}
		if e.Req == "" {
			continue
		}
		k := e.Session + "\x00" + e.Req
		r, ok := reqs[k]
		if !ok {
			r = &req{class: e.Class}
			reqs[k] = r
			reqOrder = append(reqOrder, k)
		}
		if e.Verdict != nil && e.Verdict.Action == "held" {
			r.asked = true
		}
		r.last = e
	}
	for _, k := range reqOrder {
		r := reqs[k]
		if r.class == "discovery" {
			continue
		}
		s := get(r.last.Session)
		s.Requests++
		if r.asked {
			s.Asked++
		}
		v := r.last.Verdict
		if v == nil {
			continue
		}
		switch {
		case v.Action == "allow" && v.By == "person":
			s.Approved++
		case v.Action == "allow" && v.By == "grant":
			s.Covered++
		case v.Action == "allow" && v.By == "quiet":
			s.Quiet++
		case v.Action == "allow":
			s.Passed++
		case v.Action == "deny" && v.By == "person":
			s.Rejected++
		case v.Action == "deny" && strings.Contains(v.Reason, "stopped"):
			s.Stopped++
		case v.Action == "deny":
			s.Denied++
		case v.Action == "held":
			s.TimedOut++
		case v.Action == "abandoned":
			s.GaveUp++
		case v.Action == "rejected-by-server":
			s.Refused++
		}
	}
	out := make([]*Summary, 0, len(order))
	for _, id := range order {
		out = append(out, bySession[id])
	}
	return out
}

// Print writes the summary for a person.
func (s *Summary) Print(w io.Writer) {
	fmt.Fprintf(w, "Session %s: %d request(s)\n", textsafe.Cut(s.Session, 60), s.Requests)
	fmt.Fprintf(w, "  passed without asking you: %d\n", s.Passed)
	fmt.Fprintf(w, "  asked you: %d (approved %d, rejected %d, unanswered when the agent was told to wait %d, the agent gave up %d, refused when you stopped kube-belay %d)\n",
		s.Asked, s.Approved, s.Rejected, s.TimedOut, s.GaveUp, s.Stopped)
	fmt.Fprintf(w, "  passed on an earlier yes of yours (a Helm release, a late yes): %d\n", s.Covered)
	if s.Quiet > 0 {
		fmt.Fprintf(w, "  passed quietly, without asking you (quiet mode; kube-belay log shows each with its change): %d\n", s.Quiet)
	}
	fmt.Fprintf(w, "  denied by a rule, nobody asked: %d; refused by the API server's dry run: %d\n", s.Denied, s.Refused)
	if s.PolicyEdit > 0 {
		fmt.Fprintf(w, "  THE POLICY FILE CHANGED %d time(s) while serve ran (not loaded)\n", s.PolicyEdit)
	}
	if len(s.OutOfBand) == 0 {
		fmt.Fprintf(w, "  changes NOT through kube-belay seen: none (it only watches objects it refused or held a write on)\n")
		return
	}
	fmt.Fprintf(w, "  changes NOT through kube-belay seen: %d\n", len(s.OutOfBand))
	sort.Strings(s.OutOfBand)
	for _, l := range s.OutOfBand {
		fmt.Fprintf(w, "    %s\n", textsafe.Cut(l, 300))
	}
}

// sessionSummary reads the summary of one session from a log directory.
func sessionSummary(dir, session string) (*Summary, error) {
	files, err := audit.Files(dir)
	if err != nil {
		return nil, err
	}
	events, err := audit.Read(files)
	if err != nil {
		return nil, err
	}
	var mine []audit.Event
	for _, e := range events {
		if e.Session == session {
			mine = append(mine, e)
		}
	}
	if s := Summarize(mine); len(s) > 0 {
		return s[0], nil
	}
	return &Summary{Session: session}, nil
}
