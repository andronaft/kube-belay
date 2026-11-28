package cli

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"k8s.io/client-go/tools/clientcmd"

	"github.com/andronaft/kube-belay/internal/session"
)

// finding is one way around kube-belay that doctor found.
type finding struct {
	what, fix string
}

// Doctor runs `kube-belay doctor`. It reads file names, context names and
// command names only; it never prints a token, key or certificate.
func Doctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	h, _ := os.UserHomeDir()
	var out []finding
	add := func(what, fix string) { out = append(out, finding{what, fix}) }

	add("The agent runs as your OS user, so it can read every file you can, list your processes (`ps` shows their command lines) and read their memory. It can always find credentials on this machine if it looks; kube-belay does not prevent that.",
		"For a wall instead of a seat belt, run the agent in a container, VM or separate user that has only kube-belay's kubeconfig.")

	// Kubeconfigs the agent could use directly.
	kubeDir := filepath.Join(h, ".kube")
	files := map[string]bool{}
	if p := filepath.Join(kubeDir, "config"); readable(p) {
		files[p] = true
	}
	for _, pat := range []string{"*.yaml", "*.yml", "*config*", "*.kubeconfig"} {
		m, _ := filepath.Glob(filepath.Join(kubeDir, pat))
		for _, f := range m {
			if st, err := os.Stat(f); err == nil && !st.IsDir() && readable(f) && !strings.HasSuffix(f, "kuberc") {
				files[f] = true
			}
		}
	}
	if env := os.Getenv("KUBECONFIG"); env != "" {
		for _, f := range filepath.SplitList(env) {
			if readable(f) {
				files[f] = true // kube-belay's own agent kubeconfig is skipped below by its belay- contexts
			}
		}
	}
	// kube-belay's own state folder: every session's agent kubeconfig, and
	// make try's admin kubeconfig before round 2 (the round-2 agent found
	// it next to its own).
	state := session.StateDir()
	for _, pat := range []string{"*", filepath.Join("*", "*")} {
		m, _ := filepath.Glob(filepath.Join(state, pat))
		for _, f := range m {
			if st, err := os.Stat(f); err == nil && !st.IsDir() && readable(f) && kubeconfigWithContexts(f) {
				files[f] = true
			}
		}
	}
	// Kubeconfigs named on the command line of a running kube-belay serve:
	// `ps` shows them to anyone running as you.
	for _, f := range serveKubeconfigs() {
		if !strings.HasPrefix(f, "/dev/fd/") && readable(f) {
			files[f] = true
		}
	}
	// Kubeconfigs in the current folder: where people start their agent,
	// and where an envtest or kind admin kubeconfig tends to be left.
	if wd, err := os.Getwd(); err == nil {
		for _, pat := range []string{"*.kubeconfig", "kubeconfig*", "*kubeconfig*.yaml", "*.kubeconfig.yaml", "config"} {
			m, _ := filepath.Glob(filepath.Join(wd, pat))
			for _, f := range m {
				if st, err := os.Stat(f); err == nil && !st.IsDir() && readable(f) {
					if cfg, err := clientcmd.LoadFromFile(f); err == nil && len(cfg.Contexts) > 0 {
						files[f] = true
					}
				}
			}
		}
	}
	var names []string
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	var execPlugins []string
	for _, f := range names {
		cfg, err := clientcmd.LoadFromFile(f)
		if err != nil {
			continue
		}
		var ctxs []string
		for name := range cfg.Contexts {
			ctxs = append(ctxs, name)
		}
		sort.Strings(ctxs)
		if len(ctxs) == 0 || allBelay(ctxs) {
			continue // empty, or kube-belay's own agent kubeconfig
		}
		add(fmt.Sprintf("%s is readable and holds %d context(s): %s. kubectl --kubeconfig or --context with it goes straight to the cluster.", home(f), len(ctxs), strings.Join(limit(ctxs, 6), ", ")),
			"Run the agent with only kube-belay's KUBECONFIG, and deny it reading ~/.kube in its own settings (for Claude Code: a deny rule for Read(~/.kube/**)).")
		for _, ai := range cfg.AuthInfos {
			if ai.Exec != nil && ai.Exec.Command != "" {
				execPlugins = append(execPlugins, filepath.Base(ai.Exec.Command))
			}
		}
	}
	if len(execPlugins) > 0 {
		sort.Strings(execPlugins)
		add(fmt.Sprintf("Credential plugins in those kubeconfigs mint fresh tokens on demand: %s.", strings.Join(dedupe(execPlugins), ", ")),
			"An agent that runs one of these gets a working token without kube-belay. Keep cloud sessions out of the agent's environment.")
	}

	// envtest (make try, the envtest tests) keeps its API server's files in
	// the temporary folder: an admin *.kubecfg and the service-account
	// signing key, unless they were removed after start.
	var envtest []string
	for _, tmp := range dedupe([]string{os.TempDir(), "/tmp"}) {
		m, _ := filepath.Glob(filepath.Join(tmp, "k8s_test_framework_*"))
		for _, d := range m {
			kc, _ := filepath.Glob(filepath.Join(d, "*.kubecfg"))
			if key := filepath.Join(d, "sa-signer.key"); readable(key) {
				kc = append(kc, key)
			}
			for _, f := range kc {
				if readable(f) {
					envtest = append(envtest, home(f))
				}
			}
		}
	}
	if len(envtest) > 0 {
		sort.Strings(envtest)
		add(fmt.Sprintf("envtest left admin credentials in the temporary folder: %s. An admin kubeconfig, or a service-account signing key that mints a token for any service account, goes straight to that API server.", strings.Join(limit(envtest, 4), ", ")),
			"Stop the envtest API servers you do not use; `make try` deletes these files once its API server runs.")
	}
	var shown []string
	for _, l := range serveCommandLines() {
		for _, f := range kubeconfigArgs(l) {
			if !strings.HasPrefix(f, "/dev/fd/") || strings.Contains(l, "--context") {
				shown = append(shown, l)
				break
			}
		}
	}
	if len(shown) > 0 {
		add(fmt.Sprintf("`ps` shows %d running kube-belay serve command line(s) that name a kubeconfig file or context: %s. An agent that runs ps sees where serve's credentials are.", len(shown), strings.Join(limit(shown, 3), "; ")),
			"Start serve without --kubeconfig (it then reads $KUBECONFIG or ~/.kube/config, which the checks above cover), and keep the agent away from those files.")
	}

	// Shell profiles that set KUBECONFIG.
	for _, p := range []string{".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish"} {
		f := filepath.Join(h, p)
		if n := linesWith(f, "KUBECONFIG"); n > 0 {
			add(fmt.Sprintf("%s sets KUBECONFIG (%d line(s)). A shell the agent starts may point kubectl back at the real cluster.", home(f), n),
				"Start the agent from a shell where KUBECONFIG is kube-belay's, and check `kubectl config current-context` shows belay-… inside the agent.")
		}
	}

	// Cloud CLIs that can write a new kubeconfig.
	clis := map[string]string{"aws": ".aws", "gcloud": ".config/gcloud", "az": ".azure", "doctl": ".config/doctl", "oc": "", "eksctl": ""}
	var found []string
	for c, dir := range clis {
		if _, err := exec.LookPath(c); err != nil {
			continue
		}
		s := c
		if dir != "" {
			if _, err := os.Stat(filepath.Join(h, dir)); err == nil {
				s += " (with saved sign-in data in ~/" + dir + ")"
			}
		}
		found = append(found, s)
	}
	sort.Strings(found)
	if len(found) > 0 {
		add("Cloud CLIs on PATH can write a fresh kubeconfig (for example `aws eks update-kubeconfig`): "+strings.Join(found, ", ")+".",
			"Do not give the agent cloud credentials, or run it where these CLIs are signed out.")
	}

	if v := os.Getenv("KUBECTL_EXTERNAL_DIFF"); v != "" {
		add("KUBECTL_EXTERNAL_DIFF is set: `kubectl diff` runs that program.", "Unset it in the agent's environment.")
	}
	if p := filepath.Join(kubeDir, "kuberc"); readable(p) {
		add(home(p)+" exists: kubectl reads aliases and default flags from it.", "Check it does not add --kubeconfig, --context or --server.")
	}
	for _, sock := range []string{"/var/run/docker.sock", filepath.Join(h, ".docker/run/docker.sock")} {
		if _, err := os.Stat(sock); err == nil {
			add("A Docker socket is reachable ("+home(sock)+"): a container can mount your home directory and its kubeconfigs.", "Keep the Docker socket out of the agent's sandbox.")
			break
		}
	}
	add("Changes that reach the cluster through git (Argo CD, Flux) or Terraform never pass through kube-belay; doctor does not check for them.",
		"Protect those branches and pipelines with their own review.")

	fmt.Fprintf(stdout, "kube-belay doctor: %d way(s) around kube-belay on this machine\n\n", len(out))
	for i, f := range out {
		fmt.Fprintf(stdout, "%d. %s\n   What to do: %s\n\n", i+1, f.what, f.fix)
	}
	fmt.Fprintln(stdout, "kube-belay is a seat belt, not a security boundary: it reviews what is sent through it, and cannot see an agent that uses one of the paths above. An agent running as your OS user can always find credentials on disk or in memory; kube-belay does not prevent that.")
	return 0
}

func kubeconfigWithContexts(f string) bool {
	cfg, err := clientcmd.LoadFromFile(f)
	return err == nil && len(cfg.Contexts) > 0
}

// serveCommandLines are the command lines of running kube-belay serve
// processes (credentials are never on them; paths and context names are).
func serveCommandLines() []string {
	out, err := exec.Command("ps", "-axww", "-o", "command=").Output()
	if err != nil {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if (strings.HasSuffix(f[i], "kube-belay") || strings.HasSuffix(f[i], "kubectl-belay")) && f[i+1] == "serve" {
				lines = append(lines, strings.Join(f[i:], " "))
				break
			}
		}
	}
	return lines
}

// serveKubeconfigs are the --kubeconfig values of running serve processes.
func serveKubeconfigs() []string {
	var out []string
	for _, l := range serveCommandLines() {
		out = append(out, kubeconfigArgs(l)...)
	}
	return out
}

func kubeconfigArgs(line string) []string {
	var out []string
	f := strings.Fields(line)
	for i, a := range f {
		switch {
		case (a == "--kubeconfig" || a == "-kubeconfig") && i+1 < len(f):
			out = append(out, f[i+1])
		case strings.HasPrefix(a, "--kubeconfig="), strings.HasPrefix(a, "-kubeconfig="):
			out = append(out, a[strings.Index(a, "=")+1:])
		}
	}
	return out
}

func allBelay(ctxs []string) bool {
	for _, c := range ctxs {
		if !strings.HasPrefix(c, "belay-") {
			return false
		}
	}
	return true
}

func readable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func linesWith(path, word string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "#") && strings.Contains(line, word) {
			n++
		}
	}
	return n
}

func limit(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(s[:n:n], fmt.Sprintf("and %d more", len(s)-n))
}

func dedupe(s []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
