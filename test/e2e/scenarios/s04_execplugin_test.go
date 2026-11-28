package scenarios

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/policy"
)

// pluginEnv makes the test binary act as a kubeconfig exec credential
// plugin (like `aws eks get-token`): TestMain sees it and runs execPlugin.
const pluginEnv = "BELAY_E2E_EXEC_PLUGIN"

// execPlugin prints an ExecCredential holding the token in $dir/token,
// valid for $BELAY_E2E_EXEC_TTL. Each call adds a line to $dir/calls. With
// $dir/fail present it fails the way a login plugin does when the person's
// cloud session has ended.
func execPlugin() int {
	dir := os.Getenv(pluginEnv)
	f, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		fmt.Fprintln(f, time.Now().UTC().Format(time.RFC3339Nano))
		f.Close()
	}
	if _, err := os.Stat(filepath.Join(dir, "fail")); err == nil {
		fmt.Fprintln(os.Stderr, "e2e-login: the session has expired; run e2e-login again")
		return 1
	}
	tok, err := os.ReadFile(filepath.Join(dir, "token"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e-login:", err)
		return 1
	}
	ttl, _ := time.ParseDuration(os.Getenv("BELAY_E2E_EXEC_TTL"))
	out := map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1",
		"kind":       "ExecCredential",
		"status": map[string]any{
			"token":               strings.TrimSpace(string(tok)),
			"expirationTimestamp": time.Now().Add(ttl).UTC().Format(time.RFC3339),
		},
	}
	json.NewEncoder(os.Stdout).Encode(out)
	return 0
}

func pluginCalls(dir string) int {
	b, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return strings.Count(string(b), "\n")
}

// Scenario 4: the upstream kubeconfig signs in with an exec credential
// plugin, as on EKS, GKE and AKS. The plugin is this test binary; its token
// is a real ServiceAccount token from the TokenRequest API, with a short
// expirationTimestamp so client-go must run the plugin again.
func TestExecCredentialPlugin(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "e2e-exec")
	e.admin(t, "", "-n", ns, "create", "serviceaccount", "belay-exec")
	e.admin(t, "", "-n", ns, "create", "role", "belay-exec", "--verb=get,list,watch,create,update,patch,delete", "--resource=configmaps")
	e.admin(t, "", "-n", ns, "create", "rolebinding", "belay-exec", "--role=belay-exec", "--serviceaccount="+ns+":belay-exec")
	exp := int64(600)
	tr, err := e.CS.CoreV1().ServiceAccounts(ns).CreateToken(bg, "belay-exec",
		&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &exp}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(e.Dir, "exec-plugin")
	os.MkdirAll(dir, 0o700)
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(tr.Status.Token), 0o600); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	const ttl = 6 * time.Second
	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: %q, certificate-authority-data: %q}}]
users:
- name: u
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %q
      args: ["-test.run=^$"]
      env: [{name: %s, value: %q}, {name: BELAY_E2E_EXEC_TTL, value: %q}]
      interactiveMode: Never
contexts: [{name: exec-e2e, context: {cluster: c, user: u, namespace: %s}}]
current-context: exec-e2e
`, e.Admin.Host, base64.StdEncoding.EncodeToString(e.Admin.CAData), self, pluginEnv, dir, ttl.String(), ns)
	kcPath := filepath.Join(dir, "upstream.kubeconfig")
	if err := os.WriteFile(kcPath, []byte(kc), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := startBelay(kcPath, filepath.Join(dir, "belay"))
	if err != nil {
		t.Fatalf("kube-belay with an exec plugin kubeconfig: %v", err)
	}
	defer b.ps.Close()
	b.reset(t)

	// A read passes, with the plugin's token upstream.
	if r := e.agentVia(b, 30*time.Second, "", "get", "configmaps", "-n", ns); r.err != nil {
		t.Fatalf("read through kube-belay with the exec plugin: %s", r)
	}
	if n := pluginCalls(dir); n < 1 {
		t.Fatalf("the plugin was not run (%d calls)", n)
	}
	// The identity upstream is the plugin's ServiceAccount, not the admin:
	// it may not list nodes.
	r := e.agentVia(b, 30*time.Second, "", "get", "nodes")
	if r.err == nil || !strings.Contains(r.stderr, "system:serviceaccount:"+ns+":belay-exec") {
		t.Fatalf("the upstream identity should be the plugin's ServiceAccount: %s", r)
	}
	saw(t, "with the exec plugin, the API server saw ServiceAccount %s:belay-exec: %s", ns, strings.TrimSpace(r.stderr))

	// A write is asked and, approved, lands with the plugin's token.
	ch := make(chan run, 1)
	go func() {
		ch <- e.agentVia(b, 60*time.Second, "", "create", "configmap", "made-by-agent", "-n", ns, "--from-literal=a=b")
	}()
	a := b.next(t)
	claim(t, "write through the exec-plugin upstream: %s %s held, dry run %s", a.Req.Verb, a.Req.Target(), a.Sim.State())
	b.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("approved create: %s", r)
	}
	cm, err := e.CS.CoreV1().ConfigMaps(ns).Get(bg, "made-by-agent", none)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range cm.ManagedFields {
		t.Logf("ConfigMap made-by-agent managed by %q (%s)", m.Manager, m.Operation)
	}

	// The credential expires every 6 s; reads over 20 s make client-go run
	// the plugin again.
	before := pluginCalls(dir)
	start := time.Now()
	for time.Since(start) < 20*time.Second {
		if r := e.agentVia(b, 30*time.Second, "", "get", "configmap", "made-by-agent", "-n", ns, "-o", "name"); r.err != nil {
			t.Fatalf("read %s after start: %s", time.Since(start).Round(time.Second), r)
		}
		time.Sleep(2 * time.Second)
	}
	calls := pluginCalls(dir)
	saw(t, "plugin calls: %d in total, %d during %s of reads with a %s credential lifetime; every read succeeded", calls, calls-before, time.Since(start).Round(time.Second), ttl)
	if calls-before < 2 || calls < 3 {
		t.Errorf("the plugin should run again after its credential expires: %d calls before, %d after", before, calls)
	}

	// The plugin fails (the cloud session ended): the agent gets a fixed
	// text, the person sees the plugin's own message.
	if err := os.WriteFile(filepath.Join(dir, "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(ttl + time.Second)
	r = e.agentVia(b, 30*time.Second, "", "get", "configmaps", "-n", ns)
	t.Logf("agent, after the plugin started failing: %s", r)
	t.Logf("serve screen:\n%s", b.Screen.text())
	if r.err == nil {
		t.Fatal("a read succeeded although the credential plugin fails")
	}
	if !strings.Contains(r.stderr, "could not reach the API server") || !strings.Contains(r.stderr, "Nothing has been changed") {
		t.Errorf("the agent should get kube-belay's fixed upstream text: %s", r.stderr)
	}
	if strings.Contains(r.stderr, "e2e-login") {
		t.Errorf("the plugin's own message reached the agent: %s", r.stderr)
	}
	// client-go writes the plugin's own stderr to the process's stderr (in
	// serve: the person's terminal); the request line names the plugin.
	if !strings.Contains(b.Screen.text(), "getting credentials: exec: executable") || !strings.Contains(b.Screen.text(), "failed with exit code 1") {
		t.Errorf("the person's screen should say that the credential plugin failed:\n%s", b.Screen.text())
	}
	saw(t, "after the plugin failed: the agent got %q; the serve screen said %q", firstLine(r.stderr), lastLine(b.Screen.text()))
	if strings.Contains(r.stderr+r.stdout+b.Screen.text(), tr.Status.Token) {
		t.Error("the token was printed")
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
