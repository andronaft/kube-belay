package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/consequence"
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
	Covered    int // passed on an earlier yes: [r], a Helm release, a late yes
	Denied     int // by a rule or by kube-belay, nobody asked
	Refused    int // by the API server's dry run
	Stopped    int // refused because serve was stopped
	OutOfBand  []string
	PolicyEdit int
	// Serious are the first writes with a high or critical finding and what
	// became of them; SeriousN counts all of them.
	Serious  []SeriousWrite
	SeriousN int
}

// SeriousWrite is a write with a high or critical finding.
type SeriousWrite struct {
	Req, Verb, Target, Outcome string
	Findings                   []consequence.Finding // high and critical only, most severe first
}

// maxSerious is how many serious writes a summary lists.
const maxSerious = 10

// Summarize builds one Summary per session, in the order sessions start.
func Summarize(events []audit.Event) []*Summary {
	type req struct {
		asked    bool
		class    string
		last     audit.Event
		verb     string
		target   string
		findings []consequence.Finding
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
		if len(e.Findings) > 0 {
			r.findings = e.Findings
		}
		if e.Verb != "" {
			r.verb = e.Verb
		}
		if e.Target != "" {
			r.target = e.Target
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
		if r.class == "write" && consequence.MaxSeverity(r.findings).Rank() >= consequence.High.Rank() {
			s.SeriousN++
			if len(s.Serious) < maxSerious {
				sw := SeriousWrite{Req: r.last.Req, Verb: r.verb, Target: r.target, Outcome: outcome(v)}
				for _, f := range r.findings {
					if f.Severity.Rank() >= consequence.High.Rank() {
						sw.Findings = append(sw.Findings, f)
					}
				}
				sort.SliceStable(sw.Findings, func(i, j int) bool { return sw.Findings[i].Severity.Rank() > sw.Findings[j].Severity.Rank() })
				s.Serious = append(s.Serious, sw)
			}
		}
		if v == nil {
			continue
		}
		switch {
		case v.Action == "allow" && v.By == "person":
			s.Approved++
		case v.Action == "allow" && v.By == "grant":
			s.Covered++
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

// outcome says in words what became of a request, from its last verdict.
func outcome(v *audit.Verdict) string {
	switch {
	case v == nil:
		return "no decision in the log"
	case v.Action == "allow" && v.By == "person":
		return "you approved it"
	case v.Action == "allow" && v.By == "grant":
		return "passed on an earlier yes of yours"
	case v.Action == "allow" && v.By == "observe":
		return "passed: observe mode holds nothing"
	case v.Action == "allow":
		return "passed without asking you"
	case v.Action == "deny" && v.By == "person":
		return "you rejected it"
	case v.Action == "deny":
		return "denied"
	case v.Action == "held":
		return "unanswered; not sent"
	case v.Action == "abandoned":
		return "the agent gave up; not sent"
	case v.Action == "rejected-by-server":
		return "refused by the API server's dry run"
	}
	return textsafe.Cut(v.Action, 40)
}

// Print writes the summary for a person.
func (s *Summary) Print(w io.Writer) {
	fmt.Fprintf(w, "Session %s: %d request(s)\n", textsafe.Cut(s.Session, 60), s.Requests)
	fmt.Fprintf(w, "  passed without asking you: %d\n", s.Passed)
	fmt.Fprintf(w, "  asked you: %d (approved %d, rejected %d, unanswered when the agent was told to wait %d, the agent gave up %d, refused when you stopped kube-belay %d)\n",
		s.Asked, s.Approved, s.Rejected, s.TimedOut, s.GaveUp, s.Stopped)
	fmt.Fprintf(w, "  passed on an earlier yes of yours ([r], a Helm release, a late yes): %d\n", s.Covered)
	fmt.Fprintf(w, "  denied by a rule, nobody asked: %d; refused by the API server's dry run: %d\n", s.Denied, s.Refused)
	if s.SeriousN > 0 {
		fmt.Fprintf(w, "  writes with a high or critical finding: %d\n", s.SeriousN)
		for _, sw := range s.Serious {
			fmt.Fprintf(w, "    %s %s %s: %s\n", textsafe.Cut(sw.Req, 20), textsafe.Cut(sw.Verb, 30), textsafe.Cut(sw.Target, 100), sw.Outcome)
			for i, f := range sw.Findings {
				if i == 2 && len(sw.Findings) > 3 {
					fmt.Fprintf(w, "        and %d more\n", len(sw.Findings)-2)
					break
				}
				fmt.Fprintf(w, "        %s %s %s\n", textsafe.Cut(f.ID, 10), f.Severity, textsafe.Cut(f.Message, 160))
			}
		}
		if s.SeriousN > len(s.Serious) {
			fmt.Fprintf(w, "    and %d more (kube-belay log shows each)\n", s.SeriousN-len(s.Serious))
		}
	}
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
