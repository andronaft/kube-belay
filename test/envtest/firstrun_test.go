package envtest

// Tests for the first-run improvements of round 1 (part B), with the real
// kubectl (and helm, when it is installed) against envtest.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

// kubectl get secrets asks for a table: it passes as names only; the full
// objects are still asked.
func TestSecretsListIsNamesOnly(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "fr-sec")
	e.setup(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: db, namespace: fr-sec}\nstringData: {password: hunter2}\n", "apply", "-f", "-")
	r := e.kubectlRun("", "get", "secrets", "-n", ns)
	if r.err != nil || !strings.Contains(r.stdout, "db") || !strings.Contains(r.stdout, "Opaque") || e.q.Len() != 0 {
		t.Fatalf("get secrets: %s", r)
	}
	r = e.kubectlRun("", "get", "secrets", "-A")
	if r.err != nil || !strings.Contains(r.stdout, "fr-sec") {
		t.Fatalf("get secrets -A: %s", r)
	}
	t.Logf("kubectl get secrets through kube-belay, no prompt:\n%s", r.stdout)
	// Round 2: a plain list (-o name, -o yaml) passes too, with the values
	// emptied and a warning.
	for _, o := range []string{"name", "yaml"} {
		r = e.kubectlRun("", "get", "secrets", "-n", ns, "-o", o)
		if r.err != nil || e.q.Len() != 0 || !strings.Contains(r.stdout, "db") || strings.Contains(r.stdout, "aHVudGVyMg") || strings.Contains(r.stdout, "hunter2") ||
			!strings.Contains(r.stderr, "values were removed") {
			t.Fatalf("get secrets -o %s: %s", o, r)
		}
	}
	ch := e.kubectlAsync("", "get", "secret", "db", "-n", ns, "-o", "yaml")
	a := e.next(t)
	if a.Req.Class != "sensitive-read" || !strings.Contains(renderAsk(a), "Its client receives every value") {
		t.Fatalf("-o yaml: %s\n%s", a.Req.Class, renderAsk(a))
	}
	e.answer(a, policy.Deny, "")
	if r := wait(t, ch); strings.Contains(r.stdout, "aHVudGVyMg") || !strings.Contains(r.stderr, "do not try to read it another way") {
		t.Fatalf("rejected read: %s", r)
	}
}

// A write whose dry run changes nothing passes without a person.
func TestNoChangePatchPasses(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "fr-noop")
	e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v")
	r := e.kubectlRun("", "patch", "configmap/c", "-n", ns, "--type=merge", "-p", `{"data":{"k":"v"}}`)
	if r.err != nil || e.q.Len() != 0 || !strings.Contains(r.stderr, "changes nothing") {
		t.Fatalf("no-op patch: %s", r)
	}
	t.Logf("kubectl printed for a no-op patch:\n%s%s", r.stdout, r.stderr)
}

// One kubectl apply of several objects: one answer covers the rest of the
// command, except an object with a high finding, which is asked on its own.
func TestRestOfOneApply(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "fr-rest")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	var docs []string
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		docs = append(docs, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cfg-"+n+", namespace: "+ns+"}\ndata: {k: v}\n")
	}
	docs = append(docs, strings.Replace(strings.SplitN(strings.ReplaceAll(deploy, "NS", ns), "---", 2)[0], "replicas: 3", "replicas: 0", 1))
	ch := e.kubectlAsync(strings.Join(docs, "---\n"), "apply", "-f", "-")
	a := e.next(t)
	if !approve.RestAllowed(a) || a.Req.CreateName != "cfg-a" || !strings.Contains(a.Req.Target(), "configmap/cfg-a") {
		t.Fatalf("first ask: %s %v", a.Req.Target(), approve.RestAllowed(a))
	}
	e.q.Answer(a, approve.Verdict{Action: policy.Allow, Rest: true})
	b := e.next(t) // the scale to zero, asked on its own
	hasFinding(t, b, "KB114")
	if approve.RestAllowed(b) {
		t.Error("[r] offered on a high finding")
	}
	e.answer(b, policy.Deny, "")
	r := wait(t, ch)
	if strings.Count(r.stdout, "created") != 5 {
		t.Fatalf("apply: %s", r)
	}
	t.Logf("one apply of 6 objects: 2 prompts; kubectl printed:\n%s%s", r.stdout, r.stderr)
}

// A no to exec reaches kubectl with its note, and kubectl's retry over
// the other protocol is not asked again.
func TestExecNoReachesTheAgent(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "fr-exec")
	e.setup(t, "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: "+ns+"}\nspec: {containers: [{name: c, image: busybox}]}\n", "apply", "-f", "-")
	ch := e.kubectlAsync("", "exec", "p", "-n", ns, "--", "ls", "/")
	a := e.next(t)
	e.answer(a, policy.Deny, "no shell in prod-like pods please")
	r := wait(t, ch)
	if !strings.Contains(r.stderr, "no shell in prod-like pods please") || e.q.Len() != 0 {
		t.Fatalf("exec no: queue %d\n%s", e.q.Len(), r)
	}
	t.Logf("kubectl printed for a rejected exec:\n%s", r.stderr)
}

// A client that gives up while held closes the prompt; the log says the
// agent stopped waiting.
func TestClientTimeoutClosesThePrompt(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "fr-timeout")
	e.setup(t, "", "create", "configmap", "c", "-n", ns)
	ch := e.kubectlAsync("", "label", "configmap/c", "-n", ns, "x=y", "--request-timeout=2s")
	a := e.next(t)
	r := wait(t, ch)
	select {
	case <-a.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the prompt stayed open after kubectl gave up")
	}
	if e.q.Len() != 0 {
		t.Fatal("still queued")
	}
	t.Logf("kubectl printed when it gave up first: %s", strings.TrimSpace(r.stderr))
}

// Observe mode: nothing is blocked; the agent is told what would have
// happened.
func TestObserveModeWithKubectl(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "fr-observe")
	e.setup(t, "", "create", "configmap", "c", "-n", ns)
	e.srv.SetObserve(true)
	defer e.srv.SetObserve(false)
	r := e.kubectlRun("", "delete", "configmap", "c", "-n", ns)
	if r.err != nil || e.q.Len() != 0 || !strings.Contains(r.stderr, "observe mode, nothing is protected") {
		t.Fatalf("observe: %s", r)
	}
	if e.cmExists(t, ns, "c") {
		t.Fatal("observe mode blocked the delete")
	}
	t.Logf("kubectl printed in observe mode:\n%s", r.stderr)
}

// Helm through kube-belay: its release records are labelled as Helm release records
// bookkeeping, and "the rest of this command" covers the install.
func TestHelmInstall(t *testing.T) {
	e := need(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	ns := e.namespace(t, "fr-helm")
	chart := filepath.Join(e.home, "tiny")
	os.MkdirAll(filepath.Join(chart, "templates"), 0o700)
	os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("apiVersion: v2\nname: tiny\nversion: 0.1.0\n"), 0o600)
	os.WriteFile(filepath.Join(chart, "templates", "cm.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: tiny-cfg}\ndata: {k: v}\n"), 0o600)
	os.WriteFile(filepath.Join(chart, "templates", "svc.yaml"), []byte("apiVersion: v1\nkind: Service\nmetadata: {name: tiny-svc}\nspec: {ports: [{port: 80}], selector: {app: tiny}}\n"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helm, "install", "tiny", chart, "-n", ns)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+e.agentKC, "HOME="+e.home, "HELM_CACHE_HOME="+e.home+"/hc", "HELM_CONFIG_HOME="+e.home+"/hcfg", "HELM_DATA_HOME="+e.home+"/hd")
	done := make(chan []byte, 1)
	go func() { out, _ := cmd.CombinedOutput(); done <- out }()
	var asked []string
	helmNotes := 0
	for {
		select {
		case out := <-done:
			t.Logf("helm asked %d time(s): %v; Helm notes %d\n%s", len(asked), asked, helmNotes, out)
			if !strings.Contains(string(out), "STATUS: deployed") {
				t.Fatalf("helm install failed:\n%s", out)
			}
			if helmNotes == 0 {
				t.Error("no prompt said it was a Helm release record")
			}
			if len(asked) > 3 {
				t.Errorf("helm install of 2 objects asked %d times", len(asked))
			}
			if _, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(context.Background(), "tiny-cfg", metav1.GetOptions{}); err != nil {
				t.Fatal(err)
			}
			return
		case <-time.After(200 * time.Millisecond):
			for e.q.Len() > 0 {
				a, _ := e.q.Next(context.Background())
				asked = append(asked, a.Req.Verb+" "+a.Req.Target())
				if approve.HelmNote(a.Req, nil) != "" || strings.Contains(renderAsk(a), "Helm") {
					helmNotes++
				}
				e.q.Answer(a, approve.Verdict{Action: policy.Allow, Rest: approve.RestAllowed(a)})
			}
		}
	}
}
