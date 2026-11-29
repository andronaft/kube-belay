package envtest

// Wave 3, review of the hook, round 3: -f split by a comma and walked
// through a symlink (R3-1, R3-2), the client's cache in the person's home
// (R3-5), and a deterministic, smaller form of the reviewer's fuzzing of
// the path-agreement invariant.

import (
	"bytes"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/andronaft/kube-belay/internal/cli"
)

// R3-1, R3-2: the outside Secret's body never leaves the machine; an
// accepted -f sends exactly the file inside the folder.
func TestW3Review3FilesStayInTheFolder(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r3-files")
	t.Setenv("PATH", assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	out, _ := filepath.EvalSymlinks(t.TempDir())
	secret := filepath.Join(out, "prod-secret.yaml")
	body := "apiVersion: v1\nkind: Secret\nmetadata: {name: prod, namespace: " + ns + "}\nstringData: {password: OUTSIDE-VALUE-123}\n"
	writeTree(t, out, map[string]string{"prod-secret.yaml": body})
	writeTree(t, proj, map[string]string{
		"a.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: inside, namespace: " + ns + "}\ndata: {a: b}\n",
		"a.yaml," + secret: "decoy",
		"x.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: " + ns + "}\n",
	})
	if err := os.MkdirAll(filepath.Join(proj, "lk"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(out, filepath.Join(proj, "lk", "l")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "x.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"kubectl apply -f a.yaml," + secret, "kubectl apply -f lk/l/../x.yaml", "kubectl apply -f lk/l/x.yaml"} {
		decision, reason, reqs := e.hookIn(t, proj, c)
		if decision != "ask" || !strings.Contains(reason, "did not preview") || len(reqs) != 0 {
			t.Errorf("%q: %q %d\n%s", c, decision, len(reqs), reason)
		}
		for _, w := range reqs {
			if bytes.Contains(w.Body, []byte("OUTSIDE-VALUE")) {
				t.Errorf("%q: the outside Secret left the machine", c)
			}
		}
	}
	decision, reason, reqs := e.hookIn(t, proj, "kubectl apply -f a.yaml")
	sent := false
	for _, w := range reqs {
		if w.Method != "GET" && bytes.Contains(w.Body, []byte(`"inside"`)) {
			sent = true
		}
	}
	if decision != "ask" || !sent || strings.Contains(reason, "did not preview") {
		t.Errorf("inside: %q sent=%v\n%s", decision, sent, reason)
	}
}

// R3-5: a preview leaves nothing in the home folder (kubectl's discovery
// cache went to ~/.kube/cache/discovery/127.0.0.1_<port>), and nor does a
// helm uninstall through the hook.
func TestW3Review3NothingInHome(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r3-home")
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "KUBECACHEDIR"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Setenv("PATH", assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out, errb bytes.Buffer
	cli.Main([]string{"preview", "--kubeconfig", e.adminKubeconfig(t), "--", "kubectl", "delete", "namespace", ns}, &out, &errb)
	if !strings.Contains(out.String(), "KB101") {
		t.Fatalf("the preview did not run:\n%s%s", out.String(), errb.String())
	}
	if _, err := exec.LookPath("helm"); err == nil {
		proj, _ := filepath.EvalSymlinks(t.TempDir())
		cmd := "helm uninstall nothing -n " + ns
		in := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":%q,"tool_input":{"command":%q}}`, proj, cmd)
		cli.HookStdin = strings.NewReader(in)
		var ho, he bytes.Buffer
		t.Setenv("KUBECONFIG", e.adminKubeconfig(t))
		cli.Main([]string{"hook", "claude-code"}, &ho, &he)
		cli.HookStdin = os.Stdin
		t.Logf("helm uninstall through the hook: %s", ho.String())
	}
	var left []string
	_ = filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		// The test binary stands in for kube-belay as the client's
		// credential plugin; controller-runtime's envtest package, linked
		// into it, makes its cache folder when it starts. kube-belay does
		// not.
		envtestCache := strings.HasPrefix(p, filepath.Join(home, "Library", "Caches", "kubebuilder-envtest")) || strings.HasPrefix(p, filepath.Join(home, ".cache", "kubebuilder-envtest"))
		parent := p == filepath.Join(home, "Library") || p == filepath.Join(home, "Library", "Caches") || p == filepath.Join(home, ".cache")
		if p != home && !envtestCache && !(parent && envtestCacheMade(home)) {
			left = append(left, strings.TrimPrefix(p, home))
		}
		return nil
	})
	if len(left) > 0 {
		t.Errorf("the preview wrote into the home folder: %q", left)
	}
}

// The reviewer fuzzed the invariant that the subcommand the real client
// runs is the one the checker read (16,800 accepted argument lists, 0
// mismatches). This is a smaller, seeded form: argument lists built from
// the flag table, the prefix forms, child and alias names, "--", "-h",
// and plain words; every one the checker accepts is run with --help
// (put after the command path) and its "Usage:" compared.
func TestW3PathAgreementFuzz(t *testing.T) {
	need(t)
	bins := map[string]string{"kubectl": filepath.Join(assetDir, "kubectl")}
	if h, err := exec.LookPath("helm"); err == nil {
		if v, _ := exec.Command(h, "version", "--short").Output(); strings.HasPrefix(string(v), "v4.3") {
			bins["helm"] = h
		}
	}
	home := t.TempDir()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + home, "KUBECONFIG=" + filepath.Join(home, "none"), "KUBECTL_KUBERC=false",
		"HELM_CACHE_HOME=" + home, "HELM_CONFIG_HOME=" + home, "HELM_DATA_HOME=" + home}
	words := []string{"x", "web", "ns", "apply", "proxy", "plugin", "kustomize", "edit-last-applied", "token", "secret", "generic", "create",
		"delete", "get", "--", "-h", "--help", "-n", "deploy/web", "a=b", "1", "--namespace", "-f", "values", "all"}
	type tc struct {
		client string
		argv   []string
		path   string
	}
	r := rand.New(rand.NewSource(20261129))
	table := cli.PreviewFlagTable()
	var cases []tc
	tried := 0
	for tried = 0; len(cases) < 1500 && tried < 400000; tried++ {
		client := "kubectl"
		if bins["helm"] != "" && r.Intn(3) == 0 {
			client = "helm"
		}
		var paths []string
		for p := range table[client] {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		path := paths[r.Intn(len(paths))]
		argv := []string{client}
		for i := r.Intn(3); i > 0; i-- {
			pf := []string{"-n", "--namespace"}[r.Intn(2)]
			argv = append(argv, pf, words[r.Intn(len(words))])
		}
		argv = append(argv, strings.Fields(path)...)
		flags := strings.Fields(table[client][path])
		for i := r.Intn(6); i > 0; i-- {
			if r.Intn(3) == 0 {
				argv = append(argv, words[r.Intn(len(words))])
				continue
			}
			f := flags[r.Intn(len(flags))]
			name, arity, _ := strings.Cut(f, "=")
			short, long, ok := strings.Cut(name, "|")
			if !ok {
				long = name
			}
			flag := "--" + long
			if ok && r.Intn(2) == 0 {
				flag = "-" + short
			}
			if arity == "v" {
				argv = append(argv, flag, words[r.Intn(len(words))])
			} else {
				argv = append(argv, flag)
			}
		}
		got, err := cli.PreviewCheckPath(argv, true)
		if err != nil {
			continue
		}
		cases = append(cases, tc{client, argv, got})
	}
	usage := func(c tc) string {
		// --help right after the path words, before any "--".
		n := 1
		for n < len(c.argv) && strings.HasPrefix(c.argv[n], "-") {
			n += 2
		}
		n += len(strings.Fields(c.path))
		args := append(append(append([]string{}, c.argv[1:n]...), "--help"), c.argv[n:]...)
		cmd := exec.Command(bins[c.client], args...)
		cmd.Env, cmd.Dir = env, home
		out, _ := cmd.CombinedOutput()
		lines := strings.Split(string(out), "\n")
		for i, l := range lines {
			if strings.TrimSpace(l) == "Usage:" && i+1 < len(lines) {
				var p []string
				for _, w := range strings.Fields(lines[i+1])[1:] {
					if strings.HasPrefix(w, "-") || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz-") != "" {
						break
					}
					p = append(p, w)
				}
				return strings.Join(p, " ")
			}
		}
		if strings.Contains(string(out), "rror") {
			// The client refused the arguments (a value its flag cannot
			// parse, too many arguments): it runs nothing, which keeps the
			// invariant.
			return "(refused by the client)"
		}
		return "(no usage: " + strings.TrimSpace(string(out)) + ")"
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan tc)
	bad, refused := 0, 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range ch {
				real := usage(c)
				if real == "(refused by the client)" {
					mu.Lock()
					refused++
					mu.Unlock()
					continue
				}
				if real != c.path {
					mu.Lock()
					bad++
					t.Errorf("%q: the checker read %q, the client runs %q", c.argv, c.path, real)
					mu.Unlock()
				}
			}
		}()
	}
	for _, c := range cases {
		ch <- c
	}
	close(ch)
	wg.Wait()
	t.Logf("%d accepted argument lists of %d generated: %d ran the checked subcommand, %d were refused by the client itself, %d mismatches", len(cases), tried, len(cases)-refused-bad, refused, bad)
	if len(cases)-refused < 200 {
		t.Errorf("only %d cases ran: the test proves little", len(cases)-refused)
	}
}

func envtestCacheMade(home string) bool {
	for _, d := range []string{filepath.Join(home, "Library", "Caches", "kubebuilder-envtest"), filepath.Join(home, ".cache", "kubebuilder-envtest")} {
		if _, err := os.Stat(d); err == nil {
			return true
		}
	}
	return false
}
