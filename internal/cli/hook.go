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
	code := preview(ctx, args, strings.NewReader(""), dir, &out, &errb)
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
	if hin.Event != "PreToolUse" {
		return hookDecision{decision: hookSilent}
	}
	if hin.Tool != "Bash" {
		// PowerShell, Monitor (a Bash matcher also runs on its commands) or
		// any other tool that carries a command: kube-belay reads Bash
		// commands only, and says so when the command names a client.
		if hin.ToolInput.Command != nil && mentionsClient(*hin.ToolInput.Command) {
			return ask("kube-belay did not look at this command: it reads commands of the Bash tool only, and this is the " + hookText(hin.Tool, 40) + " tool. Nothing was run.")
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
	cargs, kctx, why := takeContext(c)
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	// Rendering a chart runs its templates, which read files (--set-file,
	// -f, .Files) into what the preview prints and can fetch (a
	// values.schema.json $ref, getHostByName): review round 2, N2 and N3.
	// The hook previews only Helm commands that act on stored releases.
	if client == "helm" && !hookHelmPaths[c.path] {
		return ask("kube-belay did not preview this command: rendering a chart runs its templates and can read files and fetch before you agree. To see what it would change, run yourself: kube-belay preview -- helm …. Nothing was run.")
	}
	// The client runs where the agent's command would: relative -f paths
	// mean the same files.
	if hin.Cwd == "" || !filepath.IsAbs(hin.Cwd) {
		return ask("kube-belay did not preview this command: the hook's input names no absolute folder for it to run in. Nothing was run.")
	}
	if st, err := os.Stat(hin.Cwd); err != nil || !st.IsDir() {
		return ask("kube-belay did not preview this command: the folder it would run in (" + hookText(hin.Cwd, 120) + ") is not an existing folder here. Nothing was run.")
	}
	if why := hookRefuses(c, hin.Cwd); why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	bin, why := clientBinary(client, hin.Cwd)
	if why != "" {
		return ask("kube-belay did not preview this command: " + why + ". Nothing was run.")
	}
	// The flag table is for one version of each client: another version's
	// flags may be read wrong.
	version, err := hookClientVersion(client, bin)
	if err != nil {
		return ask("kube-belay did not preview this command: it could not read the version of " + hookText(bin, 120) + " (" + hookText(err.Error(), 120) + "). Nothing else was run.")
	}
	if mm := majorMinor(version); mm != generatedVersions[client] {
		return ask(fmt.Sprintf("kube-belay did not preview this command: this build knows kubectl %s and Helm %s, yours is %s %s (%s). Nothing else was run.", generatedVersions["kubectl"], generatedVersions["helm"], client, hookText(version, 40), hookText(bin, 120)))
	}
	who := hookText(bin, 120) + " " + hookText(version, 40)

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
		// The preview kills the client's process group when ctx ends; give
		// it a moment, so that nothing it started outlives the hook.
		select {
		case <-ch:
		case <-time.After(hookReap):
		}
		d := ask(fmt.Sprintf("kube-belay's preview of this command did not finish in %s, so kube-belay does not know what it would do. Nothing was changed by the preview.", budget))
		d.ran = true
		return d
	}
	d := previewDecision(r.out, r.serr, r.code, who)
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
		return nil, fmt.Sprintf("it does not start with the word kubectl or helm (it starts with %q; a path, a wrapper such as sudo, env, xargs or command, a variable assignment, an alias or a kubectl-… program is not looked through)", hookText(argv[0], 40))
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
		return fmt.Sprintf("a word that starts with = (%s), which zsh replaces with the path of a command", hookText(w, 40))
	case strings.Contains(w, "=="), strings.Contains(w, ":="):
		return fmt.Sprintf("== or := in a word (%s), which zsh can expand to the path of a command", hookText(w, 40))
	case strings.HasPrefix(w, "%"):
		return fmt.Sprintf("a word that starts with %% (%s)", hookText(w, 40))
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

// hookMaxFiles bounds the files of a -f folder the hook checks.
const hookMaxFiles = 2000

// hookRefuses says why the hook does not run a command preview accepts.
func hookRefuses(c *clientCommand, cwd string) string {
	for _, a := range c.args {
		if strings.Contains(a, "://") {
			return "it names a URL (" + hookText(a, 80) + "), which the client would fetch before you agreed to anything"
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
	for _, f := range c.flags {
		if c.client == "kubectl" && f.name == "filename" {
			if why := insideFolder(f.value, cwd); why != "" {
				return "-f " + hookText(f.value, 80) + ": " + why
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

// insideFolder checks a -f path: a regular file, or a folder of regular
// files and folders, inside cwd after symlinks are resolved. The client
// reads what -f names outside any sandbox; a file there that is not the
// agent's (a kubeconfig, a manifest of someone else's) must not become a
// request or a finding before the person agreed (review round 2).
func insideFolder(p, cwd string) string {
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	outside := "it is outside the folder the command runs in; the hook reads only files there"
	if !within(filepath.Clean(p), filepath.Clean(cwd)) {
		return outside
	}
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "the command's folder cannot be resolved"
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "it does not exist or cannot be resolved"
	}
	if !within(real, root) {
		return outside + " (after its symlinks)"
	}
	st, err := os.Lstat(real)
	if err != nil {
		return "it cannot be read"
	}
	if st.Mode().IsRegular() {
		return ""
	}
	if !st.IsDir() {
		return "it is not a regular file"
	}
	n := 0
	bad := ""
	_ = filepath.WalkDir(real, func(path string, d os.DirEntry, err error) error {
		n++
		switch {
		case err != nil:
			bad = "a file in it cannot be read"
		case n > hookMaxFiles:
			bad = fmt.Sprintf("it holds more than %d files", hookMaxFiles)
		case d.Type()&os.ModeSymlink != 0:
			bad = "it holds a symlink (" + hookText(path, 80) + "); the hook reads only regular files"
		case !d.IsDir() && !d.Type().IsRegular():
			bad = "it holds something that is not a regular file (" + hookText(path, 80) + ")"
		}
		if bad != "" {
			return filepath.SkipAll
		}
		return nil
	})
	return bad
}

func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// clientBinary finds the kubectl or helm the preview would run: on PATH
// as an absolute path (Go's lookup refuses a PATH entry like "." that
// resolves in the current folder), and not inside the folder the agent
// works in, which the agent can write. It returns the path, or why not.
func clientBinary(client, cwd string) (string, string) {
	bin, err := exec.LookPath(client)
	if err != nil {
		if errors.Is(err, exec.ErrDot) {
			return "", fmt.Sprintf("the %s on PATH is in the current folder (a relative PATH entry), which the agent can write", client)
		}
		return "", fmt.Sprintf("%s is not on the hook's PATH", client)
	}
	real, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return "", fmt.Sprintf("the %s on PATH cannot be resolved", client)
	}
	for _, dir := range []string{cwd, os.Getenv("CLAUDE_PROJECT_DIR")} {
		if dir == "" {
			continue
		}
		if d, err := filepath.EvalSymlinks(dir); err == nil {
			dir = d
		}
		for _, p := range []string{bin, real} {
			if within(p, dir) {
				return "", fmt.Sprintf("the %s on PATH (%s) is inside the project folder, which the agent can write", client, hookText(p, 120))
			}
		}
	}
	return bin, ""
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
func previewDecision(out []byte, serr string, code int, who string) hookDecision {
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
	// The context and server first: the Bash tool's shell may use another
	// kubeconfig or an alias, and then this is not the cluster it changes.
	fmt.Fprintf(&b, "kube-belay preview with %s on context %s (%s), a dry run; nothing was changed: ", who, hookText(rep.Context, 60), hookText(rep.Cluster, 80))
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
		msg := it.f.Message
		if fixed, ok := hookServerText[it.f.ID]; ok {
			msg = fixed
		}
		fmt.Fprintf(&b, "\n%s %s %s", sevMark(it.f.Severity), hookText(it.f.ID, 8), hookText(msg, 160))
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
