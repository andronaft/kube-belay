package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// What `kube-belay preview` lets a client command be. The client runs with
// a kubeconfig that points at kube-belay, and everything here exists so
// that it cannot talk to the cluster any other way or run anything but the
// subcommand that was checked.
//
// The rules close classes, not inputs (review of the Claude Code hook,
// round 1):
//
//   - The subcommand is the first argument. kubectl and helm are cobra
//     programs, and cobra finds the subcommand by skipping flags; a flag it
//     does not know swallows the next word as its value. So
//     `kubectl --helm-command apply kustomize …` ran `kubectl kustomize`
//     while an earlier version of this file, which took the unknown flag as
//     a boolean, checked `apply`. Nothing may come before the subcommand.
//   - A subcommand with children names its child next (`create secret
//     generic`, `rollout restart`), from a list of built-in ones: an
//     unknown child of `kubectl create` is a plugin (`kubectl-create-zzz`).
//   - Every flag must be known, with whether it takes the next argument as
//     its value (previewflags_gen.go, measured on the real kubectl and
//     helm). A flag kube-belay does not know is refused, not guessed.

// previewClient describes one client.
type previewClient struct {
	// children lists, for each command path with subcommands, the ones
	// preview runs; own marks paths that also run on their own
	// (`kubectl apply -f`, `kubectl create -f`).
	children map[string][]string
	own      map[string]bool
	// notRun are the other built-in children of a path, which preview
	// does not run; their names still count as subcommand names.
	notRun map[string][]string
	// aliases maps a path's other names to its own name, by parent.
	aliases map[string]map[string]string
	// forbidden long flags, with why.
	forbidden map[string]string
}

func set(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

const (
	whyElsewhere = "it points the client at another kubeconfig, server or credential, past kube-belay"
	whyIdentity  = "preview runs as you, with your kubeconfig; impersonation is not previewed"
	whyProgram   = "it runs a local program, which a preview must not do"
	whyEditor    = "it starts your editor, which a preview must not do"
	whyWrites    = "it writes files on this machine where the command says, which a preview must not do"
)

var previewClients = map[string]previewClient{
	"kubectl": {
		children: map[string][]string{
			"": {"apply", "create", "delete", "patch", "replace", "scale", "set", "label", "annotate", "rollout", "autoscale",
				"expose", "taint", "cordon", "uncordon", "drain", "run", "get", "describe", "diff", "auth"},
			// edit-last-applied starts an editor; it is not here.
			"apply": {"set-last-applied", "view-last-applied"},
			// token mints a credential; preview refuses it anyway.
			"create": {"clusterrole", "clusterrolebinding", "configmap", "cronjob", "deployment", "ingress", "job", "namespace",
				"poddisruptionbudget", "priorityclass", "quota", "role", "rolebinding", "secret", "service", "serviceaccount"},
			"create secret":  {"generic", "tls", "docker-registry"},
			"create service": {"clusterip", "nodeport", "loadbalancer", "externalname"},
			"set":            {"env", "image", "resources", "selector", "serviceaccount", "subject"},
			"rollout":        {"history", "pause", "restart", "resume", "status", "undo"},
			"auth":           {"can-i", "reconcile", "whoami"},
		},
		own:    set("apply", "create"),
		notRun: map[string][]string{"apply": {"edit-last-applied"}, "create": {"token"}},
		aliases: map[string]map[string]string{
			"create": {"cm": "configmap", "ns": "namespace", "sa": "serviceaccount", "deploy": "deployment", "svc": "service",
				"resourcequota": "quota", "pc": "priorityclass", "pdb": "poddisruptionbudget", "cj": "cronjob", "ing": "ingress"},
			"set": {"sa": "serviceaccount"},
		},
		forbidden: map[string]string{
			"kubeconfig": whyElsewhere, "server": whyElsewhere, "context": whyElsewhere, "cluster": whyElsewhere, "user": whyElsewhere,
			"token": whyElsewhere, "certificate-authority": whyElsewhere, "client-certificate": whyElsewhere, "client-key": whyElsewhere,
			"insecure-skip-tls-verify": whyElsewhere, "tls-server-name": whyElsewhere, "username": whyElsewhere, "password": whyElsewhere,
			"kuberc": whyElsewhere, "proxy-url": whyElsewhere,
			"as": whyIdentity, "as-group": whyIdentity, "as-uid": whyIdentity, "as-user-extra": whyIdentity,
			"edit": whyEditor, "cache-dir": whyWrites, "profile": whyWrites, "profile-output": whyWrites,
		},
	},
	"helm": {
		children: map[string][]string{
			"":    {"install", "upgrade", "uninstall", "rollback", "test", "status", "list", "get", "history"},
			"get": {"all", "hooks", "manifest", "metadata", "notes", "values"},
		},
		aliases: map[string]map[string]string{
			"": {"delete": "uninstall", "del": "uninstall", "un": "uninstall", "ls": "list", "hist": "history"},
		},
		forbidden: map[string]string{
			"kubeconfig": whyElsewhere, "kube-apiserver": whyElsewhere, "kube-context": whyElsewhere, "kube-token": whyElsewhere,
			"kube-ca-file": whyElsewhere, "kube-insecure-skip-tls-verify": whyElsewhere, "kube-tls-server-name": whyElsewhere,
			"kube-as-user": whyIdentity, "kube-as-group": whyIdentity,
			"post-renderer": whyProgram, "post-renderer-args": whyProgram,
			"output-dir":        whyWrites,
			"enable-dns":        "it lets the chart's templates look up host names, which a preview must not do",
			"dependency-update": "it fetches the chart's dependencies and writes them into the chart folder, which a preview must not do",
		},
	},
}

// flagSpec is one command path's flags: long name to whether it takes the
// next argument as its value, and the one-letter forms.
type flagSpec struct {
	long  map[string]bool
	short map[byte]string // letter to long name
}

// previewFlags is generatedFlags, parsed.
var previewFlags = func() map[string]map[string]flagSpec {
	out := map[string]map[string]flagSpec{}
	for client, paths := range generatedFlags {
		out[client] = map[string]flagSpec{}
		for path, list := range paths {
			fs := flagSpec{long: map[string]bool{}, short: map[byte]string{}}
			for _, f := range strings.Fields(list) {
				name, arity, _ := strings.Cut(f, "=")
				short, long, ok := strings.Cut(name, "|")
				if !ok {
					short, long = "", name
				}
				fs.long[long] = arity == "v"
				if len(short) == 1 {
					fs.short[short[0]] = long
				}
			}
			out[client][path] = fs
		}
	}
	return out
}()

// clientCommand is a checked client command.
type clientCommand struct {
	client string
	path   string // the command path, aliases resolved: "delete", "create secret generic", "get values"
	args   []string
	// flags holds the long names of the flags given, with their values
	// ("" for a flag without one).
	flags []flagUse
}

// flagUse is one flag given: its long name, its value ("" for none), and
// where it is in args (at, and n words).
type flagUse struct {
	name, value string
	at, n       int
}

// contextFlag is the client's flag that picks a kubeconfig context: in
// front of the subcommand it is read as such (and refused: preview has its
// own --context).
var contextFlag = map[string]string{"kubectl": "context", "helm": "kube-context"}

func (c *clientCommand) has(name string) bool {
	for _, f := range c.flags {
		if f.name == name {
			return true
		}
	}
	return false
}

// parseClientCommand checks a client command (argv[0] is kubectl or helm)
// by the rules above.
func parseClientCommand(argv []string) (*clientCommand, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("no command: kube-belay preview -- kubectl delete namespace shop")
	}
	client := filepath.Base(argv[0])
	spec, ok := previewClients[client]
	if !ok {
		return nil, fmt.Errorf("preview runs kubectl or helm, not %s", quoted(argv[0], 60))
	}
	forbidden := spec.forbidden
	words := argv[1:]
	known := func(parent string) string {
		var k []string
		k = append(k, spec.children[parent]...)
		sort.Strings(k)
		return strings.Join(k, ", ")
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("%s has no subcommand; preview runs: %s", client, known(""))
	}
	prefix, i, err := readPrefix(client, words, forbidden)
	if err != nil {
		return nil, err
	}
	if i >= len(words) {
		return nil, fmt.Errorf("%s has no subcommand; preview runs: %s", client, known(""))
	}
	path := ""
	for {
		kids, hasKids := spec.children[path]
		if !hasKids {
			break
		}
		if i >= len(words) || strings.HasPrefix(words[i], "-") {
			if spec.own[path] {
				break
			}
			return nil, fmt.Errorf("%s %s needs one of its subcommands: %s", client, path, known(path))
		}
		w := words[i]
		if a, ok := spec.aliases[path][w]; ok {
			w = a
		}
		if !contains(kids, w) {
			what := "a plugin, an interactive command or one that never writes"
			if path != "" {
				what = "not one of its built-in subcommands kube-belay knows; kubectl runs a plugin for an unknown one"
			}
			return nil, fmt.Errorf("preview does not run %s %s (%s); it runs: %s", client, strings.TrimSpace(path+" "+quoted(words[i], 60)), what, known(path))
		}
		path = strings.TrimSpace(path + " " + w)
		i++
	}
	fs, ok := previewFlags[client][path]
	if !ok {
		return nil, fmt.Errorf("preview does not run %s %s", client, path)
	}
	// On these commands --user is the binding's subject, a flag of the
	// command itself that hides kubectl's global --user (review round 7, B1).
	if client == "kubectl" && subjectUserPaths[path] {
		f2 := map[string]string{}
		for k, v := range forbidden {
			if k != "user" {
				f2[k] = v
			}
		}
		forbidden = f2
	}
	cmd := &clientCommand{client: client, path: path, args: append([]string{}, words...), flags: prefix}
	rest := words[i:]
	base := i // rest[j] is args[base+j]
	// Anything that looks like a forbidden flag is refused wherever it is
	// (also as another flag's value), before "--".
	for _, a := range rest {
		if a == "--" {
			break
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if why, bad := forbidden[name]; bad && strings.HasPrefix(a, "--") {
			return nil, fmt.Errorf("%s --%s is not allowed in a preview: %s", client, name, why)
		}
	}
	for j := 0; j < len(rest); j++ {
		a := rest[j]
		switch {
		case a == "--":
			// What follows is not a flag: the container's command of
			// kubectl run and create deployment|job|cronjob. Nowhere else,
			// so that no "--" can hide a word from the checks below.
			if !dashDashPaths[client+" "+path] {
				return nil, fmt.Errorf("%s %s: \"--\" is not allowed in a preview here (only for the container command of kubectl run and create deployment, job or cronjob)", client, path)
			}
			j = len(rest)
		case strings.HasPrefix(a, "--"):
			name, value, hasValue := strings.Cut(a[2:], "=")
			takes, known := fs.long[name]
			if why, bad := forbidden[name]; bad {
				return nil, fmt.Errorf("%s --%s is not allowed in a preview: %s", client, name, why)
			}
			if !known {
				return nil, fmt.Errorf("%s %s: %s is not a flag kube-belay knows for this command (it knows those of kubectl 1.34, which kubectl 1.37 reads the same way, and Helm 4.3); a flag it does not know could change what runs, so it is refused", client, path, quoted("--"+name, 60))
			}
			at, n := base+j, 1
			if takes && !hasValue {
				if j+1 >= len(rest) {
					return nil, fmt.Errorf("%s --%s needs a value", client, name)
				}
				j++
				value = rest[j]
				n = 2
			}
			if value == "--" {
				return nil, errDashDashValue(client, name)
			}
			cmd.flags = append(cmd.flags, flagUse{name, value, at, n})
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// A cluster of one-letter flags: booleans, then at most one
			// that takes a value (the rest of the argument, or the next).
			at := base + j
			for k := 1; k < len(a); k++ {
				long, known := fs.short[a[k]]
				if !known {
					return nil, fmt.Errorf("%s %s: %s is not a flag kube-belay knows for this command; it is refused", client, path, quoted("-"+string(a[k]), 10))
				}
				if why, bad := forbidden[long]; bad {
					return nil, fmt.Errorf("%s -%c is not allowed in a preview: %s", client, a[k], why)
				}
				if fs.long[long] {
					value, n := strings.TrimPrefix(a[k+1:], "="), 1
					if k+1 == len(a) {
						if j+1 >= len(rest) {
							return nil, fmt.Errorf("%s -%c needs a value", client, a[k])
						}
						j++
						value, n = rest[j], 2
					}
					if value == "--" {
						return nil, errDashDashValue(client, long)
					}
					cmd.flags = append(cmd.flags, flagUse{long, value, at, n})
					break
				}
				if k+1 < len(a) && a[k+1] == '=' {
					if a[k+2:] == "--" {
						return nil, errDashDashValue(client, long)
					}
					cmd.flags = append(cmd.flags, flagUse{long, a[k+2:], at, 1})
					break
				}
				cmd.flags = append(cmd.flags, flagUse{long, "", at, 1})
			}
		default:
			// `kubectl create -f x` and `apply -f x` take no other word: a
			// word there is what kubectl would look up as a child or a
			// create-plugin.
			if _, hasKids := spec.children[path]; hasKids {
				return nil, fmt.Errorf("%s %s: %s is not a flag or a flag's value; %s %s takes none, and kubectl would look it up as a subcommand", client, path, quoted(a, 60), client, path)
			}
		}
	}
	// A path that has children and runs on its own (`create -f x`): cobra
	// finds a child by the first word that does not look like a flag, by
	// its own cruder reading of flags, so no word may be a child's name.
	if kids, ok := spec.children[path]; ok {
		// Every argument, also after a "--" and as a flag's value: cobra's
		// lookup lets a flag that takes a value swallow a "--" and then
		// finds the child after it (review of the hook, round 2, N1).
		for _, a := range rest {
			for _, k := range append(append(append([]string{}, kids...), spec.notRun[path]...), keys(spec.aliases[path])...) {
				if a == k {
					return nil, fmt.Errorf("%s %s: %s would be taken for the subcommand %s %s %s; give the subcommand right after %s", client, path, quoted(a, 60), client, path, k, path)
				}
			}
		}
	}
	return cmd, nil
}

// readPrefix reads what comes before the subcommand: only the namespace
// and the context, in exactly these forms (-n V, --namespace V,
// --namespace=V, and the same for the client's context flag), root flags
// whose arity cobra and this checker read the same way. Their value must
// be a plain name that is not a subcommand's (cobra's lookup of the
// subcommand is cruder than its flag parsing). It returns the flags and
// the index of the subcommand.
func readPrefix(client string, words []string, forbidden map[string]string) ([]flagUse, int, error) {
	var prefix []flagUse
	i := 0
	for i < len(words) && strings.HasPrefix(words[i], "-") {
		name, value, n := "", "", 1
		a := words[i]
		switch {
		case a == "-n" || a == "--namespace" || a == "--"+contextFlag[client]:
			name = strings.TrimLeft(a, "-")
			if i+1 < len(words) {
				value, n = words[i+1], 2
			}
		case strings.HasPrefix(a, "--namespace=") || strings.HasPrefix(a, "--"+contextFlag[client]+"="):
			name, value, _ = strings.Cut(a[2:], "=")
		default:
			return nil, 0, fmt.Errorf("%s %s: in a preview only -n, --namespace and --%s may come before the subcommand (%s [-n NS] <subcommand> [flags]): another flag in front of it can change which subcommand runs", client, quoted(a, 60), contextFlag[client], client)
		}
		if name == "n" {
			name = "namespace"
		}
		if value == "" || strings.HasPrefix(value, "-") || commandWords(client)[value] {
			return nil, 0, fmt.Errorf("%s %s %s: in front of the subcommand the value must be a plain name, not empty, not starting with -, and not a subcommand's name", client, quoted(a, 60), quoted(value, 60))
		}
		if why, bad := forbidden[name]; bad {
			return nil, 0, fmt.Errorf("%s --%s is not allowed in a preview: %s", client, name, why)
		}
		prefix = append(prefix, flagUse{name, value, i, n})
		i += n
	}
	return prefix, i, nil
}

// rootCommands are the top-level subcommands of kubectl 1.34 and Helm 4.3
// (with their short names), runnable by preview or not.
var rootCommands = map[string][]string{
	"kubectl": {"create", "expose", "run", "set", "explain", "get", "edit", "delete", "rollout", "scale", "autoscale", "certificate",
		"cluster-info", "top", "cordon", "uncordon", "drain", "taint", "describe", "logs", "attach", "exec", "port-forward", "proxy",
		"cp", "auth", "debug", "events", "diff", "apply", "patch", "replace", "wait", "kustomize", "label", "annotate", "completion",
		"api-resources", "api-versions", "config", "plugin", "version", "options", "alpha", "help"},
	"helm": {"completion", "create", "dependency", "dep", "dependencies", "env", "get", "help", "history", "hist", "install", "lint",
		"list", "ls", "package", "plugin", "pull", "fetch", "push", "registry", "repo", "rollback", "search", "show", "inspect", "status",
		"template", "test", "uninstall", "delete", "del", "un", "upgrade", "verify", "version"},
}

// commandWords are every subcommand and child name of a client, at any
// level, that kube-belay knows.
func commandWords(client string) map[string]bool {
	spec := previewClients[client]
	m := set(rootCommands[client]...)
	for _, kids := range spec.children {
		for _, k := range kids {
			m[k] = true
		}
	}
	for _, kids := range spec.notRun {
		for _, k := range kids {
			m[k] = true
		}
	}
	for _, al := range spec.aliases {
		for a := range al {
			m[a] = true
		}
	}
	return m
}

// PreviewCheckPath is the command path the checker reads in argv, for the
// envtest test that compares it with what the real client runs.
func PreviewCheckPath(argv []string) (string, error) {
	c, err := parseClientCommand(argv)
	if err != nil {
		return "", err
	}
	return c.path, nil
}

// subjectUserPaths are the command paths whose own --user names a subject.
var subjectUserPaths = set("create rolebinding", "create clusterrolebinding", "set subject")

// dashDashPaths are the command paths where "--" may end the flags.
var dashDashPaths = set("kubectl run", "kubectl create deployment", "kubectl create job", "kubectl create cronjob")

func errDashDashValue(client, flag string) error {
	return fmt.Errorf("%s --%s --: \"--\" as a flag's value is refused in a preview; kubectl and Helm would find a subcommand after it that the check did not", client, flag)
}

func contains(list []string, w string) bool {
	for _, x := range list {
		if x == w {
			return true
		}
	}
	return false
}

func keys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

// previewEnvDrop are environment variables the client must not inherit:
// they name another cluster, credential, storage driver, editor or
// program. Prefixes end with "*".
var previewEnvDrop = []string{
	"KUBECONFIG", "KUBECACHEDIR", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT", "KUBECTL_*", "KUBERC", "KUBE_EDITOR", "EDITOR", "VISUAL",
	"HELM_KUBE*", "HELM_DRIVER*", "HELM_NAMESPACE", "HELM_PLUGINS", "HELM_POST_RENDERER*", "PATH",
}

// clientPath is the PATH the client gets: the system folders only (the
// client itself is started by its absolute path). Not the client's own
// folder: /opt/homebrew/bin, say, holds every program the person
// installed, an editor among them (review of the hook, round 2). kubectl
// looks for plugins on PATH; in a preview it needs no program (its
// kubeconfig has a token, so it runs no exec credential plugin: those of
// the person's kubeconfig run in kube-belay's own connection), except
// diff for kubectl diff, which is in /usr/bin. Helm's plugins are off.
func clientPath() string {
	var parts []string
	for _, d := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			parts = append(parts, d)
		}
	}
	return strings.Join(parts, string(os.PathListSeparator))
}

// previewEnv is the client's environment: the caller's, without the
// variables above, with the kubeconfig that points at kube-belay and the
// PATH from clientPath.
//
// noPlugins is an empty folder: Helm loads its plugins from HELM_PLUGINS,
// and a downloader plugin is a local program Helm runs for a chart
// reference of its scheme (helm-secrets' secrets://, for one), before
// anything is dry-run. Dropping the variable would make Helm use its
// default folder, so it is set to a folder with nothing in it.
func previewEnv(environ []string, kubeconfig, noPlugins, path string) []string {
	var out []string
next:
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		for _, d := range previewEnvDrop {
			if p, isPrefix := strings.CutSuffix(d, "*"); isPrefix && strings.HasPrefix(name, p) || name == d {
				continue next
			}
		}
		out = append(out, kv)
	}
	// kuberc (kubectl 1.33+) can add default flags to every command, and
	// HELM_DRIVER=sql would make Helm store its releases outside the API.
	return append(out, "KUBECONFIG="+kubeconfig, "KUBECTL_KUBERC=false", "HELM_DRIVER=secret", "HELM_PLUGINS="+noPlugins, "PATH="+path)
}

// previewCommand checks a client command and returns the client's name
// ("kubectl" or "helm"), its command path, the arguments to run it with,
// and a note for the person when kube-belay changed them.
func previewCommand(argv []string) (client, path string, args []string, note string, err error) {
	c, err := parseClientCommand(argv)
	if err != nil {
		return "", "", nil, "", err
	}
	args = c.args
	if c.client == "kubectl" && c.path == "delete" && !c.has("wait") {
		// Nothing is deleted in a preview, so kubectl would wait for the
		// object to go for ever. The delete request is the same.
		args = insertBeforeDashDash(args, "--wait=false")
		note = "kube-belay added --wait=false: nothing is deleted in a preview, so kubectl would wait for the object to go for ever (the delete request itself is the same)"
	}
	return c.client, c.path, args, note, nil
}

func insertBeforeDashDash(args []string, flag string) []string {
	for i, a := range args {
		if a == "--" {
			return append(append(append([]string{}, args[:i]...), flag), args[i:]...)
		}
	}
	return append(args, flag)
}

// PreviewFlagTable is the generated flag table, for the envtest test that
// measures it again on the real clients.
func PreviewFlagTable() map[string]map[string]string { return generatedFlags }

// clientVersion runs `kubectl version --client -o json` or `helm version
// --short` and returns the version ("v1.34.1"). It runs in the folder and
// with the environment the client will get (review round 3, R3-4: a
// client that picks its version by folder), with no kubeconfig, in its own
// process group, for at most 5 s plus 1 s for its output (R3-6).
func clientVersion(client, bin, dir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args := []string{"version", "--short"}
	if client == "kubectl" {
		args = []string{"version", "--client", "-o", "json"}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	none := filepath.Join(os.TempDir(), "kube-belay-none")
	// An allowlisted environment, as the client's in the hook (review
	// round 5, R5-3).
	cmd.Env = append(allowEnv(os.Environ(), childBase), "PATH="+clientPath(), "KUBECONFIG="+none, "KUBECTL_KUBERC=false", "KUBECACHEDIR="+none, "HELM_PLUGINS="+none)
	cmd.Dir = dir
	cmd.WaitDelay = time.Second
	setProcessGroup(cmd)
	out, err := cmd.Output()
	killProcessGroup(cmd)
	if err != nil {
		return "", err
	}
	if client == "kubectl" {
		var v struct {
			ClientVersion struct {
				GitVersion string `json:"gitVersion"`
			} `json:"clientVersion"`
		}
		if err := json.Unmarshal(out, &v); err != nil || v.ClientVersion.GitVersion == "" {
			return "", fmt.Errorf("kubectl version said %q", strings.TrimSpace(string(out)))
		}
		return v.ClientVersion.GitVersion, nil
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return "", fmt.Errorf("helm version said nothing")
	}
	return v, nil
}

// sameFlagVersions are client versions other than the table's whose flags
// were measured and compared with the table: the help output of
// scripts/gen_preview_flags.py (no command path added or removed, no flag
// both list takes its value differently) and envtest
// TestW3PreviewFlagTableMatchesClients and TestW3PathAgreementFuzz run with
// that client (hidden flags included). A flag only that version has is not
// in the table and is refused. So preview reads its commands the same way
// and does not warn.
// kubectl 1.37 (measured on v1.37.3, 2.12.2026) adds --proxy-url and
// --as-user-extra everywhere (both on the forbidden list already),
// --detach-keys to run and --show-secrets to diff (not in the table); all
// four stay refused. Its help no longer lists run --filename: the flag is
// hidden and deprecated ("-f ... is ignored"), still accepted with a value,
// which TestW3PreviewFlagTableMatchesClients confirmed.
var sameFlagVersions = map[string]map[string]bool{"kubectl": {"1.37": true}}

// versionWarning is the WARNING preview prints when the client's flags may
// not be the table's, or "".
func versionWarning(client, bin, cver string, verr error) string {
	known := generatedVersions[client]
	if sameFlagVersions[client] != nil {
		var also []string
		for v := range sameFlagVersions[client] {
			also = append(also, v)
		}
		sort.Strings(also)
		known += " and " + strings.Join(also, ", ")
	}
	switch mm := majorMinor(cver); {
	case verr != nil:
		return fmt.Sprintf("kube-belay could not read the version of %s (%v): it knows the flags of %s %s only, and a flag of another version may be read wrong", bin, verr, client, known)
	case mm == generatedVersions[client] || sameFlagVersions[client][mm]:
		return ""
	default:
		return fmt.Sprintf("this %s is %s; kube-belay knows the flags of %s %s only, and a flag of another version may be read wrong: check the command yourself", client, cver, client, known)
	}
}

var versionRE = regexp.MustCompile(`^v?(\d+)\.(\d+)\.`)

// majorMinor is "1.34" for "v1.34.1", "" when it is not a version.
func majorMinor(v string) string {
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	return m[1] + "." + m[2]
}
