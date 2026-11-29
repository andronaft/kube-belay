package cli

// `kube-belay hook claude-code`: a PreToolUse hook for Claude Code's Bash
// tool. When the command is exactly one plain kubectl or helm command that
// writes, it runs `kube-belay preview` on it (dry run only, nothing
// changes) and answers "ask" with what the preview found, so the
// consequence shows inside Claude Code's own permission prompt.
//
// It never answers "allow": it can add a prompt, never remove one. It does
// not parse shell: a command with anything the shell would interpret
// (pipes, lists, substitutions, quotes, redirects, globs, variables, line
// breaks) is not looked at and nothing is run. The contract with Claude
// Code is in docs/claude-code-hook.md, with the date it was checked.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andronaft/kube-belay/internal/consequence"
)

// HookStdin is where the hook reads Claude Code's JSON (tests replace it).
var HookStdin io.Reader = os.Stdin

// hookRunPreview runs a preview with the given arguments and returns its
// stdout, stderr and exit code; the client runs in dir. Unit tests
// replace it; ctx is cancelled when the hook gives up waiting.
var hookRunPreview = func(ctx context.Context, dir string, args []string) ([]byte, string, int) {
	var out, errb bytes.Buffer
	code := preview(args, strings.NewReader(""), dir, &out, &errb)
	return out.Bytes(), errb.String(), code
}

const hookUsage = `Usage: kube-belay hook claude-code [--timeout 25s]
       kube-belay hook claude-code --print-settings

A PreToolUse hook for Claude Code's Bash tool. It reads the hook's JSON on
standard input. For one plain kubectl or helm command that writes, it runs
kube-belay preview (a dry run: nothing changes) and asks you in Claude
Code's permission prompt, with what the preview found. It never approves a
command; for anything else it says nothing, or that it did not look.

--print-settings prints the settings.json block that installs it (it
writes nothing). See docs/claude-code-hook.md.

Flags:
`

// Hook runs `kube-belay hook …`.
func Hook(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "claude-code" {
		fmt.Fprint(stderr, hookUsage)
		return 2
	}
	fs := flag.NewFlagSet("hook claude-code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, hookUsage); fs.PrintDefaults() }
	budget := fs.Duration("timeout", 25*time.Second, "give up and ask after this long (keep it well under the hook's timeout in settings.json)")
	printSettings := fs.Bool("print-settings", false, "print the settings.json block that installs this hook, and exit")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *printSettings {
		return hookPrintSettings(stdout, stderr, *budget)
	}
	d := hookDecideSafe(HookStdin, *budget)
	if d.decision == "" {
		return 0 // no decision: Claude Code's own permission flow applies
	}
	var out struct {
		HookSpecificOutput struct {
			HookEventName            string `json:"hookEventName"`
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	out.HookSpecificOutput.HookEventName = "PreToolUse"
	out.HookSpecificOutput.PermissionDecision = d.decision
	out.HookSpecificOutput.PermissionDecisionReason = d.reason
	b, _ := json.Marshal(out) // escapes <, > and & as <…, ASCII control characters as \u00xx
	fmt.Fprintf(stdout, "%s\n", b)
	return 0
}

// hookDecideSafe is hookDecide that turns a panic into "ask": an internal
// error must never read as approval.
func hookDecideSafe(in io.Reader, budget time.Duration) (d hookDecision) {
	defer func() {
		if r := recover(); r != nil {
			d = ask("kube-belay's hook failed inside (" + hookText(fmt.Sprint(r), 120) + "), so it does not know what this command would do.")
		}
	}()
	return hookDecide(in, budget)
}

// hookDecision is the hook's answer: decision "" (none) or "ask".
type hookDecision struct {
	decision, reason string
	ran              bool // a preview was run (tests)
}

func ask(reason string) hookDecision { return hookDecision{decision: "ask", reason: reason} }

const hookSilent = ""

// hookMaxInput bounds what the hook reads from Claude Code.
const hookMaxInput = 1 << 20

// hookMaxCommand bounds the command it looks at.
const hookMaxCommand = 4096

func hookDecide(in io.Reader, budget time.Duration) hookDecision {
	raw, err := io.ReadAll(io.LimitReader(in, hookMaxInput+1))
	if err != nil || len(raw) > hookMaxInput {
		return ask("kube-belay could not read the hook's input, so it did not look at this command. Nothing was run.")
	}
	var hin struct {
		Event     string `json:"hook_event_name"`
		Tool      string `json:"tool_name"`
		Cwd       string `json:"cwd"`
		ToolInput struct {
			Command *string `json:"command"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &hin); err != nil {
		return ask("kube-belay could not read the hook's input (it is not valid JSON), so it did not look at this command. Nothing was run.")
	}
	if hin.Event != "PreToolUse" || hin.Tool != "Bash" {
		return hookDecision{decision: hookSilent}
	}
	if hin.ToolInput.Command == nil {
		return ask("kube-belay could not find the command in the hook's input, so it did not look at it. Nothing was run.")
	}
	cmd := *hin.ToolInput.Command
	if !mentionsClient(cmd) {
		return hookDecision{decision: hookSilent}
	}
	argv, why := plainCommand(cmd)
	if why != "" {
		return ask("kube-belay did not look at this command: " + why + ". It explains only one plain kubectl or helm command with nothing the shell would change (no pipes, ;, &&, $(…), quotes, redirects, globs, variables, line breaks, nothing in front of it). Nothing was run. To see what it does, run the kubectl or helm part on its own, or kube-belay preview -- … in your terminal.")
	}
	client := argv[0]
	if isRead(client, argv[1:]) {
		return hookDecision{decision: hookSilent}
	}
	cargs, kctx, why := takeContext(client, argv[1:])
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	if _, _, _, _, err := previewCommand(append([]string{client}, cargs...)); err != nil {
		return ask("kube-belay did not preview this command: " + hookText(err.Error(), 300) + ". Nothing was run.")
	}
	if why := hookRefuses(client, cargs); why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	// The client runs where the agent's command would: relative -f paths
	// and chart folders mean the same.
	if hin.Cwd != "" {
		if st, err := os.Stat(hin.Cwd); err != nil || !st.IsDir() || !filepath.IsAbs(hin.Cwd) {
			return ask("kube-belay did not preview this command: the folder it would run in (" + hookText(hin.Cwd, 120) + ") is not an existing absolute folder here. Nothing was run.")
		}
	}
	if why := clientBinary(client, hin.Cwd); why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}

	pargs := []string{"-o", "json", "--settle", "3s", "--timeout", clientTimeout(budget).String()}
	if kctx != "" {
		pargs = append(pargs, "--context", kctx)
	}
	pargs = append(append(pargs, "--", client), cargs...)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	type result struct {
		out  []byte
		serr string
		code int
	}
	ch := make(chan result, 1)
	run := hookRunPreview
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{nil, "kube-belay's hook failed inside: " + fmt.Sprint(r), 1}
			}
		}()
		o, e, c := run(ctx, hin.Cwd, pargs)
		ch <- result{o, e, c}
	}()
	var r result
	select {
	case r = <-ch:
	case <-ctx.Done():
		d := ask(fmt.Sprintf("kube-belay's preview of this command did not finish in %s, so kube-belay does not know what it would do. Nothing was changed by the preview.", budget))
		d.ran = true
		return d
	}
	d := previewDecision(r.out, r.serr, r.code)
	d.ran = true
	return d
}

// clientTimeout leaves the preview room to report after it stops the
// client, inside the hook's own budget.
func clientTimeout(budget time.Duration) time.Duration {
	t := budget - 7*time.Second
	if t < time.Second {
		t = budget / 2
	}
	return t.Round(time.Millisecond)
}

// mentionsClient reports whether the command names kubectl or helm
// anywhere (as a word, a path's last part, or a kubectl-/helm- program),
// in any letter case (macOS file names are case-insensitive). A command
// that does not is not the hook's business. This is a guess on purpose:
// `k delete …` through an alias, or `kube""ctl`, are not seen (see the doc).
func mentionsClient(cmd string) bool {
	words := strings.FieldsFunc(strings.ToLower(cmd), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
	for _, w := range words {
		if w == "kubectl" || w == "helm" || strings.HasPrefix(w, "kubectl-") || strings.HasPrefix(w, "helm-") {
			return true
		}
	}
	return false
}

// plainCommand splits a command that is exactly one plain kubectl or helm
// invocation into its words, or says why it is not one. It is not a shell
// parser: any character the shell could give a meaning to refuses the
// whole command. What is left is split on spaces, which is then exactly
// how the shell would split it.
func plainCommand(cmd string) ([]string, string) {
	if len(cmd) > hookMaxCommand {
		return nil, fmt.Sprintf("it is longer than %d bytes", hookMaxCommand)
	}
	if !utf8.ValidString(cmd) {
		return nil, "it is not valid UTF-8"
	}
	for _, r := range cmd {
		if why := shellMeaning(r); why != "" {
			return nil, "it contains " + why
		}
	}
	argv := strings.Fields(cmd) // only ' ' is left as a separator
	if len(argv) == 0 {
		return nil, "it is empty"
	}
	if argv[0] != "kubectl" && argv[0] != "helm" {
		return nil, fmt.Sprintf("it does not start with the word kubectl or helm (it starts with %q; a path, a wrapper such as sudo, env, xargs or command, a variable assignment, an alias or a kubectl-… program is not looked through)", hookText(argv[0], 40))
	}
	return argv, ""
}

// shellMeaning names the class of a character that is not plain to the
// shell, or returns "" for one that is: ASCII letters, digits, the space
// and - _ . / = : , @ + %.
func shellMeaning(r rune) string {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return ""
	}
	switch r {
	case ' ', '-', '_', '.', '/', '=', ':', ',', '@', '+', '%':
		return ""
	case '|':
		return "a pipe or || (|)"
	case ';':
		return "a command separator (;)"
	case '&':
		return "&& or a background & (&)"
	case '$':
		return "a variable or a substitution ($)"
	case '`':
		return "a command substitution (`)"
	case '<', '>':
		return "a redirect or a heredoc (< or >)"
	case '(', ')':
		return "a subshell or a substitution (( or ))"
	case '{', '}':
		return "a brace expansion or a group ({ or })"
	case '*', '?', '[', ']':
		return "a glob the shell would expand (*, ?, [ or ])"
	case '~':
		return "a ~ the shell would expand to a home folder"
	case '\'', '"':
		return "quotes"
	case '\\':
		return "a backslash"
	case '!':
		return "a ! (history expansion or negation)"
	case '#':
		return "a # (a comment)"
	case '\n', '\r':
		return "a line break"
	case '\t':
		return "a tab"
	}
	if r < 0x20 || r == 0x7f {
		return "a control character"
	}
	if r < 0x80 {
		return fmt.Sprintf("the character %q", r)
	}
	return "a character outside plain ASCII"
}

// hookReads are the subcommands that cannot change the cluster: the hook
// says nothing about them and runs nothing. Some have a second word that
// decides (kubectl rollout status vs rollout restart).
var hookReads = map[string]struct {
	verbs map[string]bool
	sub   map[string]map[string]bool
}{
	"kubectl": {
		verbs: set("get", "describe", "logs", "top", "events", "explain", "api-resources", "api-versions", "version",
			"cluster-info", "wait", "diff", "completion", "help", "options"),
		sub: map[string]map[string]bool{
			"auth":    set("can-i", "whoami"),
			"rollout": set("status", "history"),
			"config":  set("view", "get-contexts", "current-context", "get-clusters", "get-users"),
		},
	},
	"helm": {
		verbs: set("status", "list", "ls", "get", "history", "version", "env", "search", "show", "inspect", "template",
			"lint", "help", "completion", "verify"),
		sub: map[string]map[string]bool{
			"repo":       set("list", "ls"),
			"plugin":     set("list", "ls"),
			"dependency": set("list", "ls"),
			"dep":        set("list", "ls"),
		},
	},
}

// isRead reports whether a kubectl or helm command only reads. It decides
// by its first words only, and errs towards "not a read": a flag it does
// not know may swallow the next word, which then is not a read verb.
func isRead(client string, args []string) bool {
	spec := previewClients[client]
	var words []string
	skip := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-h" || a == "--help" {
			return true // help changes nothing
		}
		if skip {
			skip = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && (spec.valueFlags[a] || spec.forbidden[a] != "" || len(a) == 2 && strings.ContainsRune(spec.shortValue, rune(a[1]))) {
				skip = true
			}
			continue
		}
		words = append(words, a)
		if len(words) == 2 {
			break
		}
	}
	if len(words) == 0 {
		return false
	}
	r := hookReads[client]
	if r.verbs[words[0]] {
		return true
	}
	if sub, ok := r.sub[words[0]]; ok && len(words) > 1 {
		return sub[words[1]]
	}
	return false
}

// takeContext removes kubectl's --context (helm's --kube-context) from the
// client's arguments and returns it: preview refuses the flag on the
// client, but its own --context picks the same context of your kubeconfig
// the real command would use.
func takeContext(client string, args []string) (out []string, kctx, why string) {
	name := "--context"
	if client == "helm" {
		name = "--kube-context"
	}
	n := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		switch {
		case a == name:
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
				return nil, "", name + " has no value"
			}
			kctx = args[i+1]
			i++
			n++
		case strings.HasPrefix(a, name+"="):
			kctx = strings.TrimPrefix(a, name+"=")
			if kctx == "" {
				return nil, "", name + " has no value"
			}
			n++
		default:
			out = append(out, a)
		}
	}
	if n > 1 {
		return nil, "", name + " is given more than once"
	}
	return out, kctx, ""
}

// hookLocalFlags are flags the hook does not preview because the client
// would write a file where the agent says, or fetch from where the agent
// says, before the person has agreed to anything. preview itself allows
// them (a person at a terminal runs preview on purpose); the hook runs
// the agent's text unasked.
var hookLocalFlags = map[string]map[string]string{
	"kubectl": {
		"--cache-dir": "it writes kubectl's cache to a folder the command names", "--profile": "it writes a profile file",
		"--profile-output": "it writes a profile file where the command says", "--log-file": "it writes a log file where the command says",
		"--log-dir": "it writes log files where the command says", "-k": "a kustomization can name remote bases that kubectl would fetch",
		"--kustomize": "a kustomization can name remote bases that kubectl would fetch",
	},
	"helm": {
		"--output-dir": "it writes the rendered chart where the command says", "--repository-cache": "it writes Helm's cache where the command says",
		"--repository-config": "it reads repositories from a file the command names and fetches from them",
		"--registry-config":   "it reads registry credentials from a file the command names",
		"--content-cache":     "it writes Helm's cache where the command says", "--dependency-update": "it fetches chart dependencies",
		"--dep-up": "it fetches chart dependencies", "--repo": "it fetches the chart from a repository the command names",
	},
}

// hookRefuses says why the hook does not run a command preview accepts.
func hookRefuses(client string, args []string) string {
	flags := hookLocalFlags[client]
	dashdash := false
	for i, a := range args {
		if strings.Contains(a, "://") {
			return "it names a URL (" + hookText(a, 80) + "), which the client would fetch before you agreed to anything"
		}
		if a == "--" {
			dashdash = true
		}
		if dashdash {
			continue
		}
		name, _, _ := strings.Cut(a, "=")
		if why, bad := flags[name]; bad {
			return name + ": " + why + ", before you agreed to anything"
		}
		if a == "-" || (a == "-f" || a == "--filename" || a == "--values") && i+1 < len(args) && args[i+1] == "-" || a == "-f=-" || a == "--filename=-" || a == "--values=-" {
			return "it reads standard input, which the hook does not have"
		}
		if client == "kubectl" && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a, 'k') {
			// -k in a cluster of one-letter flags (-Rk): booleans come first.
			for _, ch := range a[1:] {
				if ch == 'k' {
					return "-k: " + flags["-k"] + ", before you agreed to anything"
				}
				if strings.ContainsRune(previewClients[client].shortValue, ch) {
					break
				}
			}
		}
	}
	return ""
}

// clientBinary checks the kubectl or helm the preview would run: it must be
// found on PATH as an absolute path (Go's lookup refuses a PATH entry like
// "." that resolves in the current folder), and not inside the folder the
// agent works in, which the agent can write.
func clientBinary(client, cwd string) string {
	bin, err := exec.LookPath(client)
	if err != nil {
		if errors.Is(err, exec.ErrDot) {
			return fmt.Sprintf("the %s on PATH is in the current folder (a relative PATH entry), which the agent can write", client)
		}
		return fmt.Sprintf("%s is not on the hook's PATH", client)
	}
	real, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return fmt.Sprintf("the %s on PATH cannot be resolved", client)
	}
	for _, dir := range []string{cwd, os.Getenv("CLAUDE_PROJECT_DIR")} {
		if dir == "" {
			continue
		}
		if d, err := filepath.EvalSymlinks(dir); err == nil {
			dir = d
		}
		for _, p := range []string{bin, real} {
			if rel, err := filepath.Rel(dir, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Sprintf("the %s on PATH (%s) is inside the project folder, which the agent can write", client, hookText(p, 120))
			}
		}
	}
	return ""
}

// hookText makes text from the cluster, the agent or the client safe for a
// permission prompt: one line, every control, bidi and invisible character
// shown as an escape (textsafe), angle brackets replaced so it cannot
// close or open a tag-like block, and cut to n runes.
func hookText(s string, n int) string {
	s = consequence.SafeText(s, n)
	return strings.NewReplacer("<", "‹", ">", "›").Replace(s)
}

const hookShown = 3 // findings shown in the prompt; the rest are counted

// previewDecision turns preview's JSON report into the hook's answer.
func previewDecision(out []byte, serr string, code int) hookDecision {
	var rep previewReport
	if code != 0 && code != 3 || json.Unmarshal(out, &rep) != nil {
		first := strings.TrimSpace(serr)
		if i := strings.IndexByte(first, '\n'); i >= 0 {
			first = first[:i]
		}
		if first == "" {
			first = fmt.Sprintf("exit status %d", code)
		}
		return ask("kube-belay could not preview this command, so it does not know what it would do: " + hookText(first, 200) + ".")
	}
	var b strings.Builder
	b.WriteString("kube-belay preview (a dry run on the API server; nothing was changed): ")
	type item struct {
		f      consequence.Finding
		target string
	}
	var items []item
	noFinding := 0
	for _, w := range rep.Writes {
		if len(w.Findings) == 0 {
			noFinding++
		}
		for _, f := range w.Findings {
			items = append(items, item{f, w.Action + " " + w.Target})
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].f.Severity.Rank() > items[j].f.Severity.Rank() })
	switch n := len(rep.Writes); {
	case n == 0:
		b.WriteString("the command sent no write")
		if rep.ExitCode != 0 {
			fmt.Fprintf(&b, " (%s ended with status %d; its output is not shown)", rep.Client, rep.ExitCode)
		}
		b.WriteString(".")
	default:
		fmt.Fprintf(&b, "%d write(s)", n)
		if rep.Worst != "" {
			fmt.Fprintf(&b, ", worst finding %s", rep.Worst)
		}
		b.WriteString(".")
	}
	for i, it := range items {
		if i == hookShown {
			fmt.Fprintf(&b, "\n… and %d more finding(s).", len(items)-hookShown)
			break
		}
		fmt.Fprintf(&b, "\n%s %s %s", sevMark(it.f.Severity), hookText(it.f.ID, 8), hookText(it.f.Message, 160))
	}
	if noFinding > 0 && len(rep.Writes) > 0 {
		fmt.Fprintf(&b, "\n%d write(s) with no finding.", noFinding)
	}
	if rep.Unknown > 0 {
		fmt.Fprintf(&b, "\n%d write(s) could NOT be dry-run: kube-belay cannot tell what they do.", rep.Unknown)
	}
	if rep.Refused > 0 {
		fmt.Fprintf(&b, "\n%d write(s) were REFUSED in the dry run and NOT judged (the real command may still send them).", rep.Refused)
	}
	if rep.Stopped != "" {
		b.WriteString("\nThe client was stopped before it finished; writes after that are not shown.")
	}
	b.WriteString("\nNot seen: what controllers, webhooks and Helm hooks do afterwards. The command that runs after your yes is not checked against this preview. Full report: kube-belay preview -- " + rep.Client + " ….")
	return ask(b.String())
}

func sevMark(s consequence.Severity) string {
	switch s {
	case consequence.Critical:
		return "CRITICAL"
	case consequence.High:
		return "HIGH"
	case consequence.Warn:
		return "warn"
	}
	return "info"
}

// hookPrintSettings prints the settings.json block that installs the hook
// with this binary's absolute path, in exec form (no shell).
func hookPrintSettings(stdout, stderr io.Writer, budget time.Duration) int {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay hook: cannot find this program's path:", err)
		return 1
	}
	args := []string{"hook", "claude-code"}
	if budget != 25*time.Second {
		args = append(args, "--timeout", budget.String())
	}
	timeout := int(budget/time.Second) + 35
	settings := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "Bash",
					"hooks": []any{map[string]any{
						"type":          "command",
						"command":       exe,
						"args":          args,
						"timeout":       timeout,
						"onFailure":     "block",
						"statusMessage": "kube-belay: previewing the kubectl/helm command",
					}},
				},
			},
		},
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(settings)
	return 0
}
