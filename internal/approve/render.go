package approve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/textsafe"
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
	title := fmt.Sprintf("──── kube-belay ─ request %s ─ %s ─ %s ", a.ID, s(a.Target.Context, 60), ShortUA(r.UserAgent))
	if n := 76 - len([]rune(title)); n > 0 {
		title += strings.Repeat("─", n)
	}
	b.WriteString(title + "\n")
	fmt.Fprintf(&b, "%s  %s\n", strings.ToUpper(r.Action()), s(r.Target(), 120))
	if a.Repeat != "" {
		fmt.Fprintf(&b, "  Asked again: %s\n", s(a.Repeat, 300))
	}
	if a.Detached() {
		fmt.Fprintf(&b, "  The agent stopped waiting at %s. A yes now lets the identical request through once, within 15 minutes, if it still does the same.\n", a.DetachedAt.Format("15:04:05"))
	}
	var after map[string]any
	if a.Sim != nil {
		after = a.Sim.After
	}
	if note := HelmNote(r, after); note != "" && a.Helm == nil {
		fmt.Fprintf(&b, "  Helm: %s.\n", note)
	}
	switch r.Class {
	case classify.Write:
		writeBody(&b, a, full)
	case classify.SensitiveRead:
		if h := a.Helm; h != nil {
			helmBody(&b, h)
			break
		}
		what := "the values of " + s(r.Target(), 120)
		if r.Verb != "get" {
			what = "every Secret in it, with its values (" + s(r.Target(), 120) + ")"
		}
		fmt.Fprintf(&b, "  What goes to the agent: %s, in full. Its client receives every value; whether the agent's model sees them depends on its command (-o name prints names only, -o yaml prints the values).\n", what)
		b.WriteString("  (`kubectl get secrets` and `-o name`/`-o yaml` lists pass without this prompt, with names and keys only.)\n")
	case classify.Connect:
		connectBody(&b, a, full)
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
	if a.Quiet != "" {
		fmt.Fprintf(&b, "  Quiet mode: asked, because %s\n", s(a.Quiet, 300))
	}
	from := s(r.UserAgent, 60)
	if a.Peer != "" {
		from += " from " + a.Peer
	}
	fmt.Fprintf(&b, "  From: %s\n", from)
	if a.Flood > 0 {
		fmt.Fprintf(&b, "  ▲ You have been asked %d times in the last minute (everything using this session's kubeconfig counts). [p] pauses the agent for %s: every request that would ask you is refused meanwhile, and the agent is told to stop and talk to you.\n", a.Flood, PauseFor)
	}
	if h := a.Helm; h != nil {
		fmt.Fprintf(&b, "  (A yes also lets through, from this connection until it is quiet for %s, this client's reads of release %s's records in %s, with their values, and its record writes that change only a record's status. A record that changes what Helm manages or runs is asked on its own, with what it lists. Never other Secrets, never the chart's objects.)\n", HelmIdle, s(h.Release, 100), s(h.Namespace, 63))
	}
	return b.String()
}

// helmBody says what a read of a release's records hands over.
func helmBody(b *strings.Builder, h *HelmListing) {
	s := consequence.SafeText
	fmt.Fprintf(b, "  What goes to the agent's Helm: the release records of %s in %s, in full. Helm release records contain the chart's values, which may include passwords; the agent's Helm reads them, and the agent can print them (`helm get values`).\n", s(h.Release, 100), s(h.Namespace, 63))
	switch {
	case h.Err != nil:
		fmt.Fprintf(b, "  Which Secrets: kube-belay could not list them (%s); only genuine records of %s (type %s) are passed on.\n", s(h.Err.Error(), 120), s(h.Release, 100), HelmRecordType)
	case len(h.Records) == 0:
		b.WriteString("  Records now: none (a new release).\n")
	default:
		fmt.Fprintf(b, "  Records now: %s\n", s(strings.Join(h.Records, ", "), 300))
	}
	if len(h.Others) > 0 {
		fmt.Fprintf(b, "  NOT passed on: %s (selected too, but not genuine Helm records of %s: kube-belay removes them from the answer).\n", s(strings.Join(h.Others, ", "), 200), s(h.Release, 100))
	}
}

// ShortUA is the client's name and version ("kubectl/v1.34.1"), not the
// platform and commit that follow it.
func ShortUA(ua string) string {
	if i := strings.IndexByte(ua, ' '); i > 0 {
		ua = ua[:i]
	}
	return consequence.SafeText(ua, 40)
}

// Keys is the key line for an ask. It names the request it answers, so a
// line printed above it can never be mistaken for it (R2-M1).
func Keys(a *Ask) string {
	k := "[y] yes  [n] no  [m] no, with a note"
	if NeedsTypedYes(a) {
		k = "[y] then type yes  [n] no  [m] no, with a note"
	}
	if a.Req.Class == classify.Write || a.Req.Class == classify.Connect {
		k += "  [d] details"
	}
	if a.Flood > 0 {
		k += "  [p] no, and pause this agent 5 min"
	}
	return fmt.Sprintf("  %s %s %s. Approve? %s", a.ID, a.Req.Action(), consequence.SafeText(a.Req.Target(), 70), k)
}

// NeedsTypedYes reports whether approving needs the word yes typed out, not
// one key: every critical finding (H1 of the round-1 review).
func NeedsTypedYes(a *Ask) bool {
	return consequence.MaxSeverity(a.Findings).Rank() >= consequence.Critical.Rank()
}

// RenderPreview is the box for one write of `kube-belay preview`: what the
// request is, what the dry run said and what follows. There is nothing to
// approve, so it has no rule, no sender and no keys.
func RenderPreview(a *Ask, full bool) string {
	var b strings.Builder
	s := consequence.SafeText
	title := fmt.Sprintf("──── %s ─ %s %s ", a.ID, strings.ToUpper(a.Req.Action()), s(a.Req.Target(), 120))
	if n := 76 - len([]rune(title)); n > 0 {
		title += strings.Repeat("─", n)
	}
	b.WriteString(title + "\n")
	if note := HelmNote(a.Req, simAfter(a)); note != "" {
		fmt.Fprintf(&b, "  Helm: %s.\n", note)
	}
	writeBody(&b, a, full)
	return b.String()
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
		case a.Req.IsEviction():
			evictionBody(b, a)
		case a.Req.Verb == "create" || sim.Before == nil:
			b.WriteString("  What changes: a new object is created.\n")
			if facts := Facts(sim.After); len(facts) > 0 {
				for _, f := range facts {
					fmt.Fprintf(b, "    %s\n", f)
				}
			}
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
		// The target is not counted, as in KB101 (the round-2 real-agent
		// run saw "3 objects (… Namespace 1)" next to KB101's "2 objects").
		fmt.Fprintf(b, "  Deleted with it: %s%d more object(s) (%s)\n", at, bl.Total-1, bl.OthersSummary(6))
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
		writeRequestBody(b, a.Req)
	}
}

// evictionBody says what an eviction does: the API server deletes the pod,
// as a delete would, because its PodDisruptionBudgets allow that now (the
// dry run passed; a budget that does not is answered as a refusal and never
// asked), and who, if anyone, starts a new one.
func evictionBody(b *strings.Builder, a *Ask) {
	s := consequence.SafeText
	fmt.Fprintf(b, "  What changes: evicts pod %s: the API server deletes it now (with its grace period), as `kubectl delete pod` would. Its PodDisruptionBudgets allow that now: the dry run passed.\n", s(a.Req.Name, 100))
	owner := ""
	for _, ref := range kobj.Slice(a.Sim.Before, "metadata", "ownerReferences") {
		if m, ok := ref.(map[string]any); ok && m["controller"] == true {
			owner = kobj.Str(ref, "kind") + " " + kobj.Str(ref, "name")
		}
	}
	switch {
	case a.Sim.Before == nil:
	case owner != "":
		fmt.Fprintf(b, "    owned by %s, whose controller normally starts a new pod in its place (on another node when this one is cordoned)\n", s(owner, 120))
	default:
		b.WriteString("    no controller owns it: nothing starts it again, it is gone\n")
	}
}

// writeRequestBody shows the whole request body (M4 of the round-1
// review: [d] used to cut kubectl's one-line JSON at 200 characters). JSON
// is indented; long lines are wrapped, never cut; Secret bodies are hidden.
func writeRequestBody(b *strings.Builder, r *classify.Request) {
	b.WriteString("  Request body (" + consequence.SafeText(r.ContentType, 80) + ", " + fmt.Sprint(len(r.Body)) + " bytes):\n")
	body := string(r.Body)
	if r.GroupResource() == "secrets" {
		body = "(hidden: it is a Secret)"
	} else if strings.Contains(r.ContentType, "json") || r.ContentType == "" {
		var out bytes.Buffer
		if json.Indent(&out, r.Body, "", "  ") == nil {
			body = out.String()
		}
	}
	for _, line := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		for _, part := range wrap(textsafe.Visible(line), 110) {
			b.WriteString("    " + part + "\n")
		}
	}
}

// wrap splits a line into pieces of at most n runes, at a space where it
// can; continuations start with "↪ ".
func wrap(s string, n int) []string {
	r := []rune(s)
	if len(r) <= n {
		return []string{s}
	}
	var out []string
	for len(r) > n {
		cut := n
		// Break after a space or a comma in the second half, so words and
		// commands stay whole where they can.
		for i := n - 1; i > n/2; i-- {
			if r[i] == ' ' || r[i] == ',' || r[i] == ';' {
				cut = i + 1
				break
			}
		}
		out = append(out, string(r[:cut]))
		r = append([]rune("↪ "), r[cut:]...)
	}
	return append(out, string(r))
}

func connectBody(b *strings.Builder, a *Ask, full bool) {
	r := a.Req
	s := consequence.SafeText
	switch r.Verb {
	case "exec":
		cmd := textsafe.Visible(strings.Join(r.ExecCommand, " "))
		shown := cmd
		if n := len([]rune(cmd)); n > 200 && !full {
			shown = string([]rune(cmd)[:200]) + fmt.Sprintf("… (+%d chars, [d] shows every argument)", n-200)
		}
		fmt.Fprintf(b, "  What follows: runs `%s` inside pod %s, with the pod's permissions and its service account token.\n", shown, s(r.Name, 100))
		if full {
			b.WriteString("  The command, one argument per line:\n")
			for i, arg := range r.ExecCommand {
				for _, part := range wrap(fmt.Sprintf("[%d] %s", i, textsafe.Visible(arg)), 110) {
					b.WriteString("    " + part + "\n")
				}
			}
		}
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

func simAfter(a *Ask) map[string]any {
	if a.Sim == nil {
		return nil
	}
	return a.Sim.After
}
