package envtest

// Wave 3, review of the hook, round 4: the person's credential plugin
// (N1) and one stream per -f file (N2, N4), on a real API server.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/andronaft/kube-belay/internal/cli"
)

// hookKC runs the hook with a given kubeconfig and PATH.
func hookKC(t *testing.T, kc, path, cwd, command string) (string, []wire) {
	t.Helper()
	l := &wireLog{}
	cli.PreviewWrap = func(rt http.RoundTripper) http.RoundTripper { l.next = rt; return l }
	cli.HookStdin = strings.NewReader(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":%q,"tool_input":{"command":%q}}`, cwd, command))
	defer func() { cli.PreviewWrap, cli.HookStdin = nil, os.Stdin }()
	t.Setenv("KUBECONFIG", kc)
	t.Setenv("PATH", path)
	t.Setenv("CLAUDE_PROJECT_DIR", "")
	var out, errb bytes.Buffer
	cli.Main([]string{"hook", "claude-code"}, &out, &errb)
	l.mu.Lock()
	defer l.mu.Unlock()
	if bad, _ := notDryRun(l.reqs); len(bad) > 0 {
		t.Errorf("sent: %q", bad)
	}
	return out.String(), append([]wire(nil), l.reqs...)
}

// N1: an `aws` the agent put in .venv/bin, first on Claude Code's PATH, is
// not run; the person's own, elsewhere, runs pinned, with a PATH without
// the agent's folder and in an empty folder, not the agent's.
func TestW3Review4CredentialPlugin(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r4-exec")
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	marker := filepath.Join(t.TempDir(), "MARKER")
	cfg := e.admin
	cred := fmt.Sprintf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"clientCertificateData":%q,"clientKeyData":%q}}`, string(cfg.CertData), string(cfg.KeyData))
	credFile := filepath.Join(t.TempDir(), "cred.json")
	if err := os.WriteFile(credFile, []byte(cred), 0o600); err != nil {
		t.Fatal(err)
	}
	plugin := func(dir, who string) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		script := "#!/bin/sh\necho \"" + who + " pwd=$(pwd -P) PATH=$PATH\" >> " + marker + "\ncat " + credFile + "\n"
		if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	venv := filepath.Join(proj, ".venv", "bin")
	plugin(venv, "agent")
	mine, _ := filepath.EvalSymlinks(t.TempDir())
	plugin(mine, "person")
	kc := filepath.Join(t.TempDir(), "kc")
	if err := os.WriteFile(kc, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: e, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: e, user: {exec: {apiVersion: client.authentication.k8s.io/v1, command: aws, args: [eks, get-token], interactiveMode: Never}}}]
contexts: [{name: e, context: {cluster: e, user: e}}]
current-context: e
`, cfg.Host, base64.StdEncoding.EncodeToString(cfg.CAData))), 0o600); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathListSeparator)
	out, reqs := hookKC(t, kc, venv+sep+assetDir+sep+mine+sep+"/usr/bin:/bin", proj, "kubectl delete configmap nothing -n "+ns)
	if !strings.Contains(out, "credential plugin “aws”") || !strings.Contains(out, "inside the folder the agent works in") || len(reqs) != 0 {
		t.Errorf("the agent's aws: %d request(s)\n%s", len(reqs), out)
	}
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("a plugin ran before the refusal: %s", b)
	}
	out, reqs = hookKC(t, kc, assetDir+sep+mine+sep+venv+sep+"/usr/bin:/bin", proj, "kubectl delete configmap nothing -n "+ns)
	b, _ := os.ReadFile(marker)
	t.Logf("%s\nmarker: %s", out, b)
	if !strings.Contains(string(b), "person pwd=") || strings.Contains(string(b), "agent") || len(reqs) == 0 {
		t.Fatalf("the person's plugin did not run as expected: %s\n%s", b, out)
	}
	if strings.Contains(string(b), "pwd="+proj) || strings.Contains(string(b), venv) {
		t.Errorf("the plugin ran in the agent's folder or with its PATH: %s", b)
	}
}

// N2, N4: the writes the hook previews are those `kubectl … --dry-run=server
// -o name` makes in the original folder, in the same order: a file that
// does not parse between two that do, a UTF-16 file with a byte-order mark,
// a folder with names and extensions in every case.
func TestW3Review4PerFileStreams(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r4-stream")
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	cm := func(n string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: " + n + ", namespace: " + ns + "}\ndata: {a: b}\n"
	}
	danger := "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: w3-r4-anon-admin}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\nsubjects: [{kind: Group, name: system:unauthenticated, apiGroup: rbac.authorization.k8s.io}]\n"
	var u16 bytes.Buffer
	u16.Write([]byte{0xff, 0xfe})
	for _, c := range utf16.Encode([]rune(cm("u16"))) {
		u16.WriteByte(byte(c))
		u16.WriteByte(byte(c >> 8))
	}
	writeTree(t, proj, map[string]string{
		"a.yaml": cm("a"), "bad.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: [\n", "u16.yaml": u16.String(), "danger.yaml": danger,
		"d/01.yaml": cm("n01"), "d/Q.yaml": cm("q"), "d/a.yaml": cm("da"), "d/b.yaml": cm("db"), "d/z.yaml": cm("dz"),
		"d/UPPER.YAML": cm("upper-ext"), "d/m.Yml": cm("mixed-ext"), "d/x.YAML.yaml": cm("double-ext"), "d/notes.txt": cm("txt"),
		"d/sub/s.yaml": cm("sub"), "d/b.json": `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"json","namespace":"` + ns + `"}}`,
	})
	sep := string(os.PathListSeparator)
	for _, c := range []string{
		"kubectl create -f a.yaml -f bad.yaml -f danger.yaml",
		"kubectl apply -f a.yaml -f bad.yaml -f danger.yaml",
		"kubectl create -f a.yaml -f u16.yaml -f danger.yaml",
		"kubectl create -f d",
		"kubectl create -R -f d",
		"kubectl apply -f d -f a.yaml",
	} {
		_, reqs := hookKC(t, e.adminKubeconfig(t), assetDir+sep+"/usr/bin:/bin", proj, c)
		var hook []string
		for _, w := range reqs {
			if w.Method == "GET" || !strings.Contains(w.Query, "dryRun") && w.Method != "DELETE" {
				continue
			}
			var o struct {
				Metadata struct{ Name string } `json:"metadata"`
			}
			if json.Unmarshal(w.Body, &o) == nil && o.Metadata.Name != "" {
				hook = append(hook, o.Metadata.Name)
			} else {
				hook = append(hook, filepath.Base(w.Path))
			}
		}
		args := append(strings.Fields(c)[1:], "--dry-run=server", "-o", "name")
		cmd := exec.Command(e.kubectl, args...)
		cmd.Dir = proj
		cmd.Env = append(os.Environ(), "KUBECONFIG="+e.adminKubeconfig(t), "HOME="+e.home)
		realOut, _ := cmd.Output()
		var real []string
		for _, l := range strings.Split(strings.TrimSpace(string(realOut)), "\n") {
			if _, n, ok := strings.Cut(l, "/"); ok && !strings.Contains(l, " ") {
				real = append(real, n)
			}
		}
		if strings.Join(hook, " ") != strings.Join(real, " ") {
			t.Errorf("%s:\n  hook previewed %q\n  kubectl did    %q", c, hook, real)
		} else {
			t.Logf("%s: %q", c, hook)
		}
	}
}
