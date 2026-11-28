package approve

import (
	"fmt"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
)

var marks = map[consequence.Severity]string{
	consequence.Critical: "✖", consequence.High: "▲", consequence.Warn: "!", consequence.Info: "·",
}

// MaxChanges is how many changed fields the box shows before "[d] full diff".
const MaxChanges = 8

// Render is the box shown to the person for one ask. Everything that comes
// from the agent or the cluster passes through SafeText, so control
// characters and long values cannot fake or hide parts of the prompt.
func Render(a *Ask, full bool) string {
	var b strings.Builder
	r := a.Req
	s := consequence.SafeText
	title := fmt.Sprintf("──── kube-belay ─ request %s ─ %s ─ %s ", a.ID, s(a.Target.Context, 60), s(r.UserAgent, 40))
	if n := 76 - len([]rune(title)); n > 0 {
		title += strings.Repeat("─", n)
	}
	b.WriteString(title + "\n")
	fmt.Fprintf(&b, "%s  %s\n", strings.ToUpper(r.Action()), s(r.Target(), 120))
	if a.Repeat != "" {
		fmt.Fprintf(&b, "  Asked again: %s\n", a.Repeat)
	}
	switch r.Class {
	case classify.Write:
		writeBody(&b, a, full)
	case classify.SensitiveRead:
		fmt.Fprintf(&b, "  What follows: the values of %s go to the agent (and into its model's context).\n", s(r.Target(), 120))
	case classify.Connect:
		connectBody(&b, a)
	default:
		fmt.Fprintf(&b, "  A %s request: %s %s\n", r.Class, r.Method, s(r.Path, 160))
	}
	rule := a.Decision.Rule
	if strings.HasPrefix(rule, "default:") {
		rule = fmt.Sprintf("default for %s requests (%s)", r.Class, a.Decision.Source)
	} else if a.Decision.Line > 0 {
		rule = fmt.Sprintf("%q (%s, line %d)", rule, a.Decision.Source, a.Decision.Line)
	}
	fmt.Fprintf(&b, "  Rule: %s\n", rule)
	from := s(r.UserAgent, 60)
	if a.Peer != "" {
		from += " from " + a.Peer
	}
	fmt.Fprintf(&b, "  From: %s\n", from)
	return b.String()
}

// Keys is the key line for an ask.
func Keys(a *Ask) string {
	k := "[y] yes  [n] no  [m] no, with a note"
	if SimilarAllowed(a) {
		k += "  [a] yes to similar for 10 min"
	}
	if a.Req.Class == classify.Write {
		k += "  [d] full diff"
	}
	return "  Approve? " + k
}

// SimilarAllowed reports whether "yes to similar" is offered: only for
// writes without critical findings.
func SimilarAllowed(a *Ask) bool {
	return a.Req.Class == classify.Write && consequence.MaxSeverity(a.Findings).Rank() < consequence.Critical.Rank()
}

func writeBody(b *strings.Builder, a *Ask, full bool) {
	sim := a.Sim
	switch {
	case sim == nil:
	case sim.Err != nil:
		b.WriteString("  Dry run on the API server: NOT possible, so kube-belay cannot tell what this does.\n")
	case sim.Rejected != nil:
		b.WriteString("  Dry run on the API server: refused.\n")
	default:
		b.WriteString("  Dry run on the API server: accepted (dryRun=All, nothing changed yet).\n")
	}
	if len(a.Changes) > 0 {
		b.WriteString("  What changes:\n")
		for i, c := range a.Changes {
			if i == MaxChanges && !full {
				fmt.Fprintf(b, "    … %d more ([d] shows all)\n", len(a.Changes)-MaxChanges)
				break
			}
			fmt.Fprintf(b, "    %s\n", c.String())
		}
	} else if sim != nil && sim.Err == nil && sim.Rejected == nil {
		switch {
		case a.Req.Verb == "create" || sim.Before == nil:
			b.WriteString("  What changes: a new object is created.\n")
		case a.Req.Verb == "delete":
			b.WriteString("  What changes: the object is deleted.\n")
		case a.Req.Verb == "deletecollection":
			b.WriteString("  What changes: every matching object is deleted.\n")
		default:
			b.WriteString("  What changes: nothing (the API server would store the same object).\n")
		}
	}
	if bl := a.Blast; bl != nil && bl.Total > 1 {
		at := ""
		if bl.Truncated {
			at = "at least "
		}
		fmt.Fprintf(b, "  Deleted with it: %s%d objects (%s)\n", at, bl.Total, bl.KindSummaryWithout("", 6))
	}
	b.WriteString("  What follows (kube-belay's reading, not the API server's):\n")
	if len(a.Findings) == 0 {
		b.WriteString("    no known risk found by kube-belay's rules\n")
	}
	for _, f := range a.Findings {
		fmt.Fprintf(b, "    %s %s %s\n", marks[f.Severity], f.ID, f.Message)
	}
	if bl := a.Blast; bl != nil {
		for _, n := range bl.Notes {
			fmt.Fprintf(b, "    (not counted: %s)\n", n)
		}
	}
	if full && len(a.Req.Body) > 0 {
		b.WriteString("  Request body (" + a.Req.ContentType + "):\n")
		body := string(a.Req.Body)
		if a.Req.GroupResource() == "secrets" {
			body = "(hidden: it is a Secret)"
		}
		for _, line := range strings.Split(body, "\n") {
			b.WriteString("    " + consequence.SafeText(line, 200) + "\n")
		}
	}
}

func connectBody(b *strings.Builder, a *Ask) {
	r := a.Req
	s := consequence.SafeText
	switch r.Verb {
	case "exec":
		fmt.Fprintf(b, "  What follows: runs `%s` inside pod %s, with the pod's permissions and its service account token.\n", s(strings.Join(r.ExecCommand, " "), 200), s(r.Name, 100))
	case "attach":
		fmt.Fprintf(b, "  What follows: attaches to the running process of pod %s (it can read its output and type into it).\n", s(r.Name, 100))
	case "portforward":
		ports := strings.Join(r.Ports, ", ")
		if ports == "" {
			ports = "(ports chosen by the client)"
		}
		fmt.Fprintf(b, "  What follows: opens a network tunnel from this machine into pod %s, port %s.\n", s(r.Name, 100), s(ports, 60))
	case "proxy":
		fmt.Fprintf(b, "  What follows: sends HTTP through the API server to %s (for nodes this reaches the kubelet API).\n", s(r.Target(), 120))
	case "ephemeralcontainers":
		fmt.Fprintf(b, "  What follows: adds a debug container to pod %s (as powerful as exec).\n", s(r.Name, 100))
	}
}
