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
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/textsafe"

	"golang.org/x/text/unicode/norm"
)

// HookStdin is where the hook reads Claude Code's JSON (tests replace it).
var HookStdin io.Reader = os.Stdin

// previewRun is one preview the hook runs: the folder, the client binary
// (found and checked once), the bytes of the files -f named (the client
// reads them on its standard input), and preview's arguments.
type previewRun struct {
	dir, bin, version string
	args              []string
}

// hookRunPreview runs a preview and returns its stdout, stderr and exit
// code. Unit tests replace it; ctx is cancelled when the hook gives up.
var hookRunPreview = func(ctx context.Context, r previewRun) ([]byte, string, int) {
	var out, errb bytes.Buffer
	code := preview(ctx, r.args, previewOpts{stdin: strings.NewReader(""), workDir: r.dir, bin: r.bin, version: r.version, hook: true, check: hookCredentials(r.dir)}, &out, &errb)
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
	if len(args) > 0 && args[0] == "token" {
		return hookToken(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "exec-plugin" {
		return hookExecPlugin(args[1:], stdout, stderr)
	}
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
	// SIGTERM, SIGINT and SIGHUP end the preview: the client's group is
	// killed and the temporary folders removed before the hook exits
	// (review round 4, N7). SIGKILL cannot be caught: what stays then is
	// in docs/claude-code-hook.md. Folders an earlier, killed hook left are
	// removed here.
	cleanStale(10 * time.Minute)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()
	hookParent = ctx
	defer func() { hookParent = context.Background() }()
	// kube-belay itself runs in an empty folder of its own: the person's
	// credential plugin, which kube-belay's connection to the cluster runs,
	// reads nothing from the agent's folder (.tool-versions, .envrc, .aws/:
	// N1). The client and the version probe get the command's folder
	// explicitly.
	if empty, err := os.MkdirTemp("", "kube-belay-hook-cwd-"); err == nil {
		if old, err := os.Getwd(); err == nil && os.Chdir(empty) == nil {
			defer func() { _ = os.Chdir(old); _ = os.RemoveAll(empty) }()
		} else {
			_ = os.RemoveAll(empty)
		}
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

// cleanStale removes the temporary folders of earlier previews and hooks
// of this user that are older than age (a hook killed with SIGKILL leaves
// its folder: the session kubeconfig of a proxy that is gone, and copies of
// -f files).
func cleanStale(age time.Duration) {
	for _, pat := range []string{"kube-belay-preview-*", "kube-belay-hook-*"} {
		list, _ := filepath.Glob(filepath.Join(os.TempDir(), pat))
		for _, d := range list {
			st, err := os.Lstat(d)
			if err != nil || !st.IsDir() || time.Since(st.ModTime()) < age || !ownedByMe(st) {
				continue
			}
			_ = os.RemoveAll(d)
		}
	}
}

// hookParent is the context the hook's preview runs under: Hook makes it
// end on SIGTERM, SIGINT or SIGHUP, so that the client's group is killed and
// the temporary folders removed (review round 4, N7).
var hookParent = context.Background()

// hookDecideSafe is hookDecide that turns a panic into "ask": an internal
// error must never read as approval.
func hookDecideSafe(in io.Reader, budget time.Duration) (d hookDecision) {
	defer func() {
		if r := recover(); r != nil {
			d = ask("kube-belay's hook failed inside (" + quoted(fmt.Sprint(r), 120) + "), so it does not know what this command would do.")
		}
	}()
	return hookDecide(in, budget)
}

// hookDecision is the hook's answer: decision "" (none) or "ask".
type hookDecision struct {
	decision, reason string
	ran              bool // a preview was run (tests)
}

// ask is a one-line answer: whatever text went into it, a control
// character or a line break in it is shown as an escape (review round 6,
// R6-4: the text of an error with the agent's newline in it reached the
// reason raw). The multi-line preview report is built by previewDecision.
func ask(reason string) hookDecision {
	return hookDecision{decision: "ask", reason: textsafe.Visible(reason)}
}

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
	if hin.Event != "PreToolUse" {
		return hookDecision{decision: hookSilent}
	}
	if hin.Tool != "Bash" {
		// PowerShell, Monitor (a Bash matcher also runs on its commands) or
		// any other tool that carries a command: kube-belay reads Bash
		// commands only, and says so when the command names a client.
		if hin.ToolInput.Command != nil && mentionsClient(*hin.ToolInput.Command) {
			return ask("kube-belay did not look at this command: it reads commands of the Bash tool only, and this is the " + quoted(hin.Tool, 40) + " tool. Nothing was run.")
		}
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
	c, err := parseClient(argv, true)
	if err != nil {
		return ask("kube-belay did not preview this command: " + hookText(err.Error(), 300) + ". Nothing was run.")
	}
	// Rendering a chart runs its templates, which read files (--set-file,
	// -f, .Files) into what the preview prints and can fetch (a
	// values.schema.json $ref, getHostByName): review round 2, N2 and N3.
	// The hook previews only Helm commands that act on stored releases.
	if client == "helm" && !hookHelmPaths[c.path] {
		return ask("kube-belay did not preview this command: rendering a chart runs its templates and can read files and fetch before you agree. To see what it would change, run yourself: kube-belay preview -- helm …. Nothing was run.")
	}
	// The client runs where the agent's command would.
	if hin.Cwd == "" || !filepath.IsAbs(hin.Cwd) {
		return ask("kube-belay did not preview this command: the hook's input names no absolute folder for it to run in. Nothing was run.")
	}
	if st, err := os.Stat(hin.Cwd); err != nil || !st.IsDir() {
		return ask("kube-belay did not preview this command: the folder it would run in (" + quoted(hin.Cwd, 120) + ") is not an existing folder here. Nothing was run.")
	}
	// Claude Code's environment, as the hook got it (review round 5).
	if why := hookEnvRefusal(hin.Cwd); why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	if why := hookRefuses(c); why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	// What -f names is copied here, through the command's folder only,
	// into a private folder; the client reads the copies (review rounds 3
	// and 4: R3-1, R3-2, N2).
	deadline := time.Now().Add(budget)
	copies, argv, why := hookFiles(c, hin.Cwd, deadline)
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	if copies != "" {
		defer os.RemoveAll(copies)
	}
	if c, err = parseClient(argv, true); err != nil {
		return ask("kube-belay did not preview this command: " + hookText(err.Error(), 300) + ". Nothing was run.")
	}
	cargs, kctx, why := takeContext(c)
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	// A flag that only makes the preview last longer: kubectl delete's
	// --wait is replaced by preview's --wait=false (review round 5, R5-2).
	if client == "kubectl" && c.path == "delete" {
		if cc, err := parseClient(append([]string{client}, cargs...), true); err == nil {
			cargs = dropFlag(cc, "wait")
		}
	}
	namespace := ""
	for _, f := range c.flags {
		if f.name == "namespace" {
			namespace = f.value
		}
	}
	// The check preview itself will make, on exactly what it will get.
	if _, _, _, _, err := previewCommand(append([]string{client}, cargs...)); err != nil {
		return ask("kube-belay did not preview this command: " + hookText(err.Error(), 300) + ". Nothing was run.")
	}
	// Your kubeconfig: only its current context (the agent choosing a
	// context would be the agent choosing which credential plugin runs
	// before you agree), and that context's plugin checked like the
	// client (review round 4, N1).
	cur, curNS, why := hookKubeconfig(hin.Cwd)
	if namespace == "" {
		namespace = curNS
	}
	if namespace == "" {
		namespace = "default"
	}
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	if kctx != "" && kctx != cur {
		return ask("kube-belay did not preview this command: the command names context " + quoted(kctx, 60) + "; this hook previews only your current context (" + quoted(cur, 60) + "). Nothing was run.")
	}
	// The client is found once; that file is checked, probed and run.
	bin, why := clientBinary(client, hin.Cwd)
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	// The flag table is for one version of each client: another version's
	// flags may be read wrong.
	version, err := hookClientVersion(client, bin, hin.Cwd)
	if err != nil {
		return ask("kube-belay did not preview this command: it could not read the version of " + quoted(bin, 120) + " (" + quoted(err.Error(), 120) + "). Nothing else was run.")
	}
	if mm := majorMinor(version); mm != generatedVersions[client] {
		return ask(fmt.Sprintf("kube-belay did not preview this command: this build knows kubectl %s and Helm %s, yours is %s %s (%s). Nothing else was run.", generatedVersions["kubectl"], generatedVersions["helm"], client, quoted(version, 40), quoted(bin, 120)))
	}
	who := quoted(bin, 120) + " " + quoted(version, 40)
	where := quoted(namespace, 63)

	pargs := []string{"-o", "json", "--settle", "3s", "--timeout", clientTimeout(budget).String()}
	if kctx != "" {
		pargs = append(pargs, "--context", kctx)
	}
	pargs = append(append(pargs, "--", client), cargs...)
	ctx, cancel := context.WithTimeout(hookParent, budget)
	defer cancel()
	type result struct {
		out  []byte
		serr string
		code int
	}
	ch := make(chan result, 1)
	run := hookRunPreview
	pr := previewRun{dir: hin.Cwd, bin: bin, version: version, args: pargs}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{nil, "kube-belay's hook failed inside: " + fmt.Sprint(r), 1}
			}
		}()
		o, e, c := run(ctx, pr)
		ch <- result{o, e, c}
	}()
	var r result
	select {
	case r = <-ch:
	case <-ctx.Done():
		// The preview kills the client's process group when ctx ends; give
		// it a moment, so that nothing it started outlives the hook.
		select {
		case <-ch:
		case <-time.After(hookReap):
		}
		msg := fmt.Sprintf("kube-belay's preview of this command did not finish in %s, so kube-belay does not know what it would do. Nothing was changed by the preview.", budget)
		if hookParent.Err() != nil {
			msg = "kube-belay's hook was stopped (a signal) before the preview finished, so kube-belay does not know what this command would do. Nothing was changed by the preview."
		}
		d := ask(msg)
		d.ran = true
		return d
	}
	d := previewDecision(r.out, r.serr, r.code, who, where)
	d.ran = true
	return d
}

// hookReap is how long the hook waits, after its time is up, for the
// preview to kill the client and return.
var hookReap = 4 * time.Second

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
	for _, w := range argv {
		if why := wordExpands(w); why != "" {
			return nil, why
		}
	}
	if argv[0] != "kubectl" && argv[0] != "helm" {
		return nil, fmt.Sprintf("it does not start with the word kubectl or helm (it starts with %s; a path, a wrapper such as sudo, env, xargs or command, a variable assignment, an alias or a kubectl-… program is not looked through)", quoted(argv[0], 40))
	}
	return argv, ""
}

// wordExpands says why a word of allowed characters would still be changed
// by bash or zsh (review of the hook, F4), or returns "".
//
//   - zsh: a word that starts with "=" is replaced by the path of the
//     command it names (`=zz` becomes /some/dir/zz, EQUALS is on by
//     default); with MAGIC_EQUAL_SUBST, so is the part after "=" or ":" in
//     an argument that looks like an assignment (`--filename==zz`, `a:=zz`).
//   - "%" at the start of a word is a job reference in both shells' job
//     builtins; refused so that no word starts with it.
//   - "~" (tilde expansion, also after "=" and ":") is refused as a
//     character already, and "+", "@", ":", ",", "." and "/" have no
//     meaning to either shell outside the forms refused above (extglob's
//     +(…) and @(…) need parentheses, brace expansion needs braces).
func wordExpands(w string) string {
	switch {
	case strings.HasPrefix(w, "="):
		return fmt.Sprintf("a word that starts with = (%s), which zsh replaces with the path of a command", quoted(w, 40))
	case strings.Contains(w, "=="), strings.Contains(w, ":="):
		return fmt.Sprintf("== or := in a word (%s), which zsh can expand to the path of a command", quoted(w, 40))
	case strings.HasPrefix(w, "%"):
		return fmt.Sprintf("a word that starts with %% (%s)", quoted(w, 40))
	}
	return ""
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

// isRead reports whether a kubectl or helm command only reads: its first
// argument is a read subcommand (and, where it has children, its second a
// read child). Before the subcommand only -n, --namespace and the context
// flag may come: another flag there can change which subcommand cobra runs
// (review of the hook, F1/F2), so such a command is not a read. There is no --help shortcut: `-h` may be a
// flag's value (`kubectl delete -f -h`).
func isRead(client string, args []string) bool {
	// Only -n/--namespace and the context flag may come first, read as
	// preview reads them.
	_, i, err := readPrefix(client, args, nil)
	if err != nil {
		return false
	}
	args = args[i:]
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return false
	}
	r := hookReads[client]
	if r.verbs[args[0]] {
		return true
	}
	if sub, ok := r.sub[args[0]]; ok && len(args) > 1 {
		return sub[args[1]]
	}
	return false
}

// dropFlag returns c's arguments without the flag name (every form).
func dropFlag(c *clientCommand, name string) []string {
	drop := map[int]bool{}
	for _, f := range c.flags {
		if f.name == name {
			for k := 0; k < f.n; k++ {
				drop[f.at+k] = true
			}
		}
	}
	var out []string
	for i, a := range c.args {
		if !drop[i] {
			out = append(out, a)
		}
	}
	return out
}

// takeContext removes kubectl's --context (helm's --kube-context) from the
// checked command and returns it: preview refuses the flag on the client,
// but its own --context picks the same context of your kubeconfig the real
// command would use. It is found by the same flag reading that checked
// the command, so a "--context" that is another flag's value is not taken.
func takeContext(c *clientCommand) (args []string, kctx, why string) {
	name := contextFlag[c.client]
	drop := map[int]bool{}
	n := 0
	for _, f := range c.flags {
		if f.name != name {
			continue
		}
		if f.value == "" {
			return nil, "", "--" + name + " has no value"
		}
		kctx = f.value
		n++
		for k := 0; k < f.n; k++ {
			drop[f.at+k] = true
		}
	}
	if n > 1 {
		return nil, "", "--" + name + " is given more than once"
	}
	for i, a := range c.args {
		if !drop[i] {
			args = append(args, a)
		}
	}
	return args, kctx, ""
}

// hookHelmPaths are the Helm commands the hook previews: they act on
// releases stored in the cluster and render no chart, read no values file
// and fetch nothing (their flags are only the release's name, the
// revision, and how to wait).
var hookHelmPaths = set("uninstall", "rollback")

// hookLocalFlags are flags the hook does not preview because the client
// would read a file, fetch, or take its configuration from where the agent
// says, before the person has agreed to anything, and could put what it
// read into the request or into what the preview reports (review round 2,
// N2). preview itself allows them (a person at a terminal runs preview on
// purpose); the hook runs the agent's text unasked. Flags that write files
// or start programs are refused by preview itself.
var hookLocalFlags = map[string]map[string]string{
	"kubectl": {
		"kustomize":     "a kustomization can name remote bases that kubectl would fetch",
		"from-file":     "it reads local files into the object",
		"from-env-file": "it reads a local file into the object",
		"patch-file":    "it reads a local file into the patch",
		"template":      "it reads a template file",
		"raw":           "it sends a file as it is, past the object checks",
		"cert":          "it reads a local file into the Secret",
		"key":           "it reads a local file into the Secret",
	},
	"helm": {
		"repo":              "it fetches the chart from a repository the command names",
		"repository-config": "it reads repositories from a file the command names and fetches from them",
		"registry-config":   "it reads registry credentials from a file the command names",
		"repository-cache":  "it uses a cache folder the command names",
		"content-cache":     "it uses a cache folder the command names",
	},
}

// hookRefuses says why the hook does not run a command preview accepts.
func hookRefuses(c *clientCommand) string {
	for _, a := range c.args {
		if strings.Contains(a, "://") {
			return "it names a URL (" + quoted(a, 80) + "), which the client would fetch before you agreed to anything"
		}
	}
	for _, f := range c.flags {
		if why, bad := hookLocalFlags[c.client][f.name]; bad {
			return "--" + f.name + ": " + why + ", before you agreed to anything"
		}
		if f.value == "-" {
			return "--" + f.name + " - reads standard input, which the hook does not have"
		}
		if f.name == "output" {
			o := strings.ToLower(f.value)
			for _, p := range []string{"go-template-file", "templatefile", "template-file", "jsonpath-file"} {
				if strings.HasPrefix(o, p) {
					return "-o " + p + " reads a template file, before you agreed to anything"
				}
			}
		}
	}
	for _, a := range c.args {
		if a == "--" {
			break
		}
		if a == "-" {
			return "it reads standard input, which the hook does not have"
		}
	}
	return ""
}

// hookMaxBytes, hookMaxFiles and hookMaxDepth bound what the hook copies
// for -f, in all.
const (
	hookMaxBytes = 8 << 20
	hookMaxFiles = 2000
	hookMaxDepth = 16
)

// hookFiles copies what -f names into a private folder and returns the
// command with each -f pointing at its copy, in the same order (review
// round 4, N2). The client then reads files the agent cannot change after
// the check, and reads them as it reads any: one stream per file (a file
// that fails does not hide the next, a UTF-16 file keeps its byte-order
// mark), a folder walked by kubectl itself in its own order with its own
// extension rules (N4). The caller removes the folder.
//
// The files are opened through os.Root on the command's folder, which
// refuses any path that leaves it, by "..", an absolute path or a symlink
// anywhere on the way (R3-2). Each is checked with Lstat before it is
// opened (a FIFO would block an open: N6), opened non-blocking, checked
// again on the open file (a regular file, the same file, one hard link: a
// hard link to a file outside is that file), and read up to the bytes left
// of the limit. A folder is copied with its regular files and folders; a
// symlink or anything else in it is refused. A -f value with a comma is
// refused (kubectl splits it: R3-1), so is a "..", and -f at all when the
// command's folder is / or your home folder or above it (compared by
// device and inode: N3, N5). Everything stops at the deadline.
func hookFiles(c *clientCommand, cwd string, deadline time.Time) (tmp string, argv []string, why string) {
	var files []flagUse
	for _, f := range c.flags {
		if f.name == "filename" {
			files = append(files, f)
		}
	}
	if len(files) == 0 || c.client != "kubectl" {
		return "", append([]string{c.client}, c.args...), ""
	}
	home, _ := os.UserHomeDir()
	if sameDir(cwd, "/") || home != "" && insideDir(home, cwd) {
		return "", nil, "-f is previewed only for files inside the folder the command runs in, and that folder (" + quoted(cwd, 80) + ") is / or your home folder or above it"
	}
	root, err := os.OpenRoot(cwd)
	if err != nil {
		return "", nil, "the command's folder cannot be opened"
	}
	defer root.Close()
	tmp, err = os.MkdirTemp("", "kube-belay-hook-")
	if err != nil {
		return "", nil, "no temporary folder"
	}
	fail := func(s string) (string, []string, string) { os.RemoveAll(tmp); return "", nil, s }
	nfiles, nbytes := 0, 0
	// What was made in the copy, by exact relative path, and by its folded
	// form (review round 5, R5-1: on a case-insensitive temporary folder
	// m/a.yaml overwrote m/A.yaml, a cluster-admin binding, and the prompt
	// showed two harmless writes). Every file is created with O_EXCL and
	// every folder with Mkdir: anything already there that this copy did not
	// make refuses the preview; two names that differ only by letter case or
	// Unicode form refuse it too, whatever the temporary folder's volume.
	made := map[string]bool{}
	folded := map[string]string{}
	claim := func(rel string) string {
		f := foldName(rel)
		if prev, ok := folded[f]; ok && prev != rel {
			return "two names differ only by letter case or Unicode form (" + quoted(prev, 60) + " and " + quoted(rel, 60) + "); the real command could read either"
		}
		folded[f] = rel
		return ""
	}
	mkdirs := func(rel string) string {
		if rel == "." || rel == "" {
			return ""
		}
		parts := strings.Split(rel, string(filepath.Separator))
		for i := range parts {
			p := filepath.Join(parts[:i+1]...)
			if made[p] {
				continue
			}
			if why := claim(p); why != "" {
				return why
			}
			if err := os.Mkdir(filepath.Join(tmp, p), 0o700); err != nil {
				return "the copy of " + quoted(p, 80) + " cannot be made (" + quoted(err.Error(), 80) + ")"
			}
			made[p] = true
		}
		return ""
	}
	copyFile := func(rel string) string {
		if time.Now().After(deadline) {
			return "the hook's time ran out while it read the files"
		}
		if made[rel] {
			return "" // the same file named twice (-f d -f d/x)
		}
		nfiles++
		if nfiles > hookMaxFiles {
			return fmt.Sprintf("-f names more than %d files", hookMaxFiles)
		}
		lst, err := root.Lstat(rel)
		if err != nil || !lst.Mode().IsRegular() {
			return quoted(rel, 80) + " is not a regular file"
		}
		f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return quoted(rel, 80) + " cannot be read inside the command's folder"
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, lst) {
			return quoted(rel, 80) + " changed while it was read"
		}
		if n, ok := linkCount(st); ok && n != 1 {
			return quoted(rel, 80) + " has more than one hard link (it may be a file outside the folder)"
		}
		left := hookMaxBytes - nbytes
		b, err := io.ReadAll(io.LimitReader(f, int64(left)+1))
		if err != nil {
			return quoted(rel, 80) + " cannot be read"
		}
		nbytes += len(b)
		if nbytes > hookMaxBytes {
			return fmt.Sprintf("the files -f names are larger than %d bytes", hookMaxBytes)
		}
		if why := mkdirs(filepath.Dir(rel)); why != "" {
			return why
		}
		if why := claim(rel); why != "" {
			return why
		}
		out, err := os.OpenFile(filepath.Join(tmp, rel), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "the copy of " + quoted(rel, 80) + " cannot be made (" + quoted(err.Error(), 80) + ")"
		}
		_, werr := out.Write(b)
		if cerr := out.Close(); werr != nil || cerr != nil {
			return "the copy cannot be written"
		}
		made[rel] = true
		return ""
	}
	var walk func(rel string, depth int) string
	walk = func(rel string, depth int) string {
		if depth > hookMaxDepth {
			return fmt.Sprintf("the folders -f names are deeper than %d", hookMaxDepth)
		}
		d, err := root.Open(rel)
		if err != nil {
			return quoted(rel, 80) + " cannot be read inside the command's folder"
		}
		entries, err := d.ReadDir(hookMaxFiles + 1)
		d.Close()
		if err != nil && err != io.EOF {
			return quoted(rel, 80) + " cannot be listed"
		}
		if why := mkdirs(rel); why != "" {
			return why
		}
		for _, e := range entries {
			p := filepath.Join(rel, e.Name())
			switch {
			case e.Type()&os.ModeSymlink != 0:
				return "the folder holds a symlink (" + quoted(p, 80) + "); the hook reads only regular files"
			case e.IsDir():
				if why := walk(p, depth+1); why != "" {
					return why
				}
			case e.Type().IsRegular():
				if why := copyFile(p); why != "" {
					return why
				}
			default:
				return quoted(p, 80) + " is not a regular file"
			}
		}
		return ""
	}
	args := append([]string{}, c.args...)
	for _, f := range files {
		v := f.value
		if strings.Contains(v, ",") {
			return fail("-f " + quoted(v, 80) + ": a comma in -f is refused, because kubectl reads it as several paths")
		}
		if v == "" {
			return fail("-f has no value")
		}
		for _, part := range strings.Split(filepath.ToSlash(v), "/") {
			if part == ".." {
				return fail("-f " + quoted(v, 80) + ": a .. in -f is refused")
			}
		}
		rel := v
		if filepath.IsAbs(v) {
			r, err := filepath.Rel(cwd, v)
			if err != nil || !within(filepath.Clean(v), filepath.Clean(cwd)) {
				return fail("-f " + quoted(v, 80) + ": it is outside the folder the command runs in; the hook reads only files there")
			}
			rel = r
		}
		rel = filepath.Clean(rel)
		st, err := root.Lstat(rel)
		if err != nil {
			return fail("-f " + quoted(v, 80) + ": it is outside the folder the command runs in or does not exist (" + quoted(err.Error(), 80) + ")")
		}
		var why string
		switch {
		case st.Mode()&os.ModeSymlink != 0:
			why = "it is a symlink; the hook reads only regular files"
		case st.IsDir():
			why = walk(rel, 0)
		default:
			why = copyFile(rel)
		}
		if why != "" {
			return fail("-f " + quoted(v, 80) + ": " + why)
		}
		// Point this -f at its copy, in the form it was written.
		cp := filepath.Join(tmp, rel)
		a := args[f.at]
		switch {
		case f.n == 2:
			args[f.at+1] = cp
		case strings.HasPrefix(a, "--filename="):
			args[f.at] = "--filename=" + cp
		case strings.HasPrefix(a, "-f="):
			args[f.at] = "-f=" + cp
		case strings.HasPrefix(a, "-f"):
			args[f.at] = "-f" + cp
		default:
			return fail("write -f on its own (not inside " + quoted(a, 20) + ")")
		}
	}
	return tmp, append([]string{c.client}, args...), ""
}

// foldName is a name's letter-case and Unicode-normalisation-insensitive
// form, as a case-insensitive file system compares names (tests replace it
// to make two names collide on any file system).
var foldName = func(s string) string { return strings.ToLower(norm.NFC.String(s)) }

func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// clientBinary finds the kubectl or helm the preview runs, once: on PATH
// as an absolute path (Go's lookup refuses a relative entry like "."),
// with its symlinks resolved; that resolved file is then checked, probed
// for its version and run, and never looked up again (review round 3,
// R3-3). It is refused (checkProgram) inside the agent's folders, compared
// by device and inode, not by text (round 4, N3), the PATH entry that
// found it included; in a version manager's shim folder; when it or its
// folder can be written by group or others; when its name is not exactly
// kubectl or helm, or it is a script (an asdf or mise shim picks a
// version by folder: R3-4).
func clientBinary(client, cwd string) (string, string) {
	bin, err := exec.LookPath(client)
	if err != nil {
		if errors.Is(err, exec.ErrDot) {
			return "", fmt.Sprintf("the %s on PATH is in the current folder (a relative PATH entry), which the agent can write", client)
		}
		return "", fmt.Sprintf("%s is not on the hook's PATH", client)
	}
	real, err := filepath.EvalSymlinks(bin)
	if err == nil {
		real, err = filepath.Abs(real)
	}
	if err != nil {
		return "", fmt.Sprintf("the %s on PATH cannot be resolved", client)
	}
	if why := checkProgram("the "+client+" on PATH", bin, real, cwd, false); why != "" {
		return "", why
	}
	if filepath.Base(real) != client {
		return "", fmt.Sprintf("%s on your PATH is %s, not a file called %s (a wrapper or a shim?); point Claude Code's PATH at the real binary", client, quoted(real, 120), client)
	}
	return real, ""
}

// quoted puts text that comes from the cluster, the command or the
// machine in visible quotes, defused (a "kube-belay" in it is written
// kube_belay(quoted), as in the API server's messages) and cut: inside the
// reason it cannot read as kube-belay's own words (review round 3, R3-7).
//
// Every character outside printable ASCII (but → and …, which kube-belay's
// own rules write) is shown as \u{XXXX} (review round 4, N8): look-alike
// quotes (″ ＂ ‟ 〞) cannot end the quote, and look-alike spellings
// (kube‐belay with U+2010, kubе-belay with a Cyrillic е) read as what they
// are. Kubernetes names are ASCII; free text such as annotations and
// messages shows its other characters escaped.
func quoted(s string, n int) string {
	s = textsafe.Defuse(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0x20 && r < 0x7f, r == '→', r == '…':
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, "\\u{%04X}", r)
		}
	}
	return "“" + hookText(b.String(), n) + "”"
}

// hookClientVersion reads the client's version (tests replace it).
var hookClientVersion = clientVersion

// hookText makes text from the cluster, the agent or the client safe for a
// permission prompt: one line, every control, bidi and invisible character
// shown as an escape (textsafe), angle brackets replaced so it cannot
// close or open a tag-like block, and cut to n runes.
func hookText(s string, n int) string {
	s = consequence.SafeText(s, n)
	return strings.NewReplacer("<", "‹", ">", "›").Replace(s)
}

const hookShown = 3 // findings shown in the prompt; the rest are counted

// hookServerText are the findings whose message quotes what the API server
// said, which can repeat text from the command itself (an object name the
// agent wrote comes back in a "not found" or "invalid" message). In the
// prompt they are shown by rule and reason only (review of the hook, F6);
// `kube-belay preview` shows the server's words, quoted as its words.
var hookServerText = map[string]string{
	"KB151": "the API server refused this write in the dry run (its message is not shown here, because it can repeat the command's own text; kube-belay preview -- … shows it)",
	"KB152": "kube-belay could not dry-run this write, so nothing is known about what it does",
	"KB153": "the API server returned a warning on the dry run (not shown here; kube-belay preview -- … shows it)",
}

// previewDecision turns preview's JSON report into the hook's answer.
func previewDecision(out []byte, serr string, code int, who, namespace string) hookDecision {
	var rep previewReport
	if code != 0 && code != 3 || json.Unmarshal(out, &rep) != nil {
		first := strings.TrimSpace(serr)
		if i := strings.IndexByte(first, '\n'); i >= 0 {
			first = first[:i]
		}
		if first == "" {
			first = fmt.Sprintf("exit status %d", code)
		}
		return ask("kube-belay could not preview this command, so it does not know what it would do: " + quoted(first, 200) + ".")
	}
	var b strings.Builder
	// The context and server first: the Bash tool's shell may use another
	// kubeconfig or an alias, and then this is not the cluster it changes.
	fmt.Fprintf(&b, "kube-belay preview with %s on context %s (%s), namespace %s, a dry run; nothing was changed: ", who, quoted(rep.Context, 60), quoted(rep.Cluster, 80), namespace)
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
	case n == 0 && rep.ExitCode != 0:
		fmt.Fprintf(&b, "%s FAILED (status %d) before it sent a write kube-belay saw, so kube-belay does NOT know what this command would do (its output is not shown).", rep.Client, rep.ExitCode)
	case n == 0:
		b.WriteString("the command sent no write.")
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
		// A finding's text holds names from the cluster and the command:
		// it is quoted as a whole and defused (R3-7). The fixed texts are
		// kube-belay's own.
		msg := quoted(it.f.Message, 160)
		if fixed, ok := hookServerText[it.f.ID]; ok {
			msg = fixed
		}
		fmt.Fprintf(&b, "\n%s %s %s", sevMark(it.f.Severity), hookText(it.f.ID, 8), msg)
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
	if n := len(rep.RefusedRequests); n > 0 {
		fmt.Fprintf(&b, "\n%d request(s) REFUSED by kube-belay and NOT previewed (exec, attach, port-forward, proxy, a token or a protocol upgrade): what they would do is not known.", n)
	}
	if len(rep.Writes) > 0 && rep.ExitCode != 0 {
		fmt.Fprintf(&b, "\n%s ended with status %d: writes it would send after that point are not shown.", rep.Client, rep.ExitCode)
	}
	if rep.Stopped != "" {
		b.WriteString("\nThe client was stopped before it finished; writes after that are not shown.")
	}
	b.WriteString("\nNot seen: what controllers, webhooks and Helm hooks do afterwards. Text in “ ” is quoted from the cluster, the command or this machine. The command that runs after your yes is not checked against this preview. Full report: kube-belay preview -- " + rep.Client + " ….")
	return hookDecision{decision: "ask", reason: b.String()}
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
					"matcher": "Bash|PowerShell",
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
