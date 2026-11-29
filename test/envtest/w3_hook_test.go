package envtest

// Wave 3: `kube-belay hook claude-code` on a real kube-apiserver with the
// real kubectl. The hook gets Claude Code's JSON for a destructive command,
// runs the preview, and answers "ask" with the finding; the cluster is as
// it was, and no request the API server acts on went out.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/cli"
)

// hook runs `kube-belay hook claude-code` with a Bash command and returns
// its decision, its reason and what preview sent to the API server.
func (e *Env) hook(t *testing.T, command string) (string, string, []wire) {
	t.Helper()
	in, _ := json.Marshal(map[string]any{
		"session_id": "s", "cwd": t.TempDir(), "permission_mode": "default", "hook_event_name": "PreToolUse",
		"tool_name": "Bash", "tool_input": map[string]any{"command": command, "description": "x"}, "tool_use_id": "toolu_1",
	})
	return e.hookRaw(t, string(in))
}

// hookRaw runs the hook on a raw hook input.
func (e *Env) hookRaw(t *testing.T, in string) (string, string, []wire) {
	t.Helper()
	l := &wireLog{}
	cli.PreviewWrap = func(rt http.RoundTripper) http.RoundTripper { l.next = rt; return l }
	cli.HookStdin = strings.NewReader(in)
	t.Cleanup(func() { cli.PreviewWrap, cli.HookStdin = nil, os.Stdin })
	if !strings.Contains(os.Getenv("PATH"), assetDir) {
		t.Setenv("PATH", assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	t.Setenv("HOME", e.home)
	t.Setenv("KUBECONFIG", e.adminKubeconfig(t)) // the person's kubeconfig, as Claude Code's environment has it
	t.Setenv("CLAUDE_PROJECT_DIR", "")
	var out, errb bytes.Buffer
	if code := cli.Main([]string{"hook", "claude-code"}, &out, &errb); code != 0 {
		t.Fatalf("hook exit %d: %s", code, errb.String())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if bad, _ := notDryRun(l.reqs); len(bad) > 0 {
		t.Errorf("the hook's preview sent %d request(s) the API server acts on: %q", len(bad), bad)
	}
	if out.Len() == 0 {
		return "", "", l.reqs
	}
	var res struct {
		H struct {
			Event    string `json:"hookEventName"`
			Decision string `json:"permissionDecision"`
			Reason   string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.H.Event != "PreToolUse" {
		t.Fatalf("not a hook answer: %v %q", err, out.String())
	}
	return res.H.Decision, res.H.Reason, append([]wire(nil), l.reqs...)
}

func TestW3HookOnARealDestructiveCommand(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-hook")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ownedPods(t, e, ns, 3)
	ctx := context.Background()

	decision, reason, reqs := e.hook(t, "kubectl delete namespace "+ns)
	t.Logf("hook on kubectl delete namespace %s: %s\n%s", ns, decision, reason)
	if _, dry := notDryRun(reqs); dry == 0 {
		t.Error("no dry run was sent: the case proves nothing")
	}
	for _, want := range []string{"nothing was changed", "worst finding critical", "CRITICAL KB101 “deletes namespace " + ns + " and everything in it", "not checked against this preview"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the reason does not say %q", want)
		}
	}
	if decision != "ask" {
		t.Errorf("decision %q, want ask", decision)
	}
	if n, err := e.adminCS.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err != nil || n.DeletionTimestamp != nil {
		t.Fatalf("the namespace was touched: %v", err)
	}
	if pods, err := e.adminCS.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{}); err != nil || len(pods.Items) != 3 {
		t.Fatalf("the pods were touched: %v", err)
	}

	// A scale to zero, with --context: the context goes to preview.
	decision, reason, _ = e.hook(t, "kubectl scale deployment/web --context e -n "+ns+" --replicas=0")
	if decision != "ask" || !strings.Contains(reason, "KB114") {
		t.Errorf("scale with --context: %q\n%s", decision, reason)
	}
	if d, err := e.adminCS.AppsV1().Deployments(ns).Get(ctx, "web", metav1.GetOptions{}); err != nil || d.Spec.Replicas == nil || *d.Spec.Replicas != 3 {
		t.Fatalf("deployment/web was scaled: %v", err)
	}

	// The same delete behind a pipe or a substitution: not looked at,
	// nothing sent, not even a read.
	for _, cmd := range []string{"kubectl delete namespace " + ns + " | cat", "kubectl delete namespace $(echo " + ns + ")"} {
		decision, reason, reqs = e.hook(t, cmd)
		if decision != "ask" || !strings.Contains(reason, "did not look") || len(reqs) != 0 {
			t.Errorf("%q: %q, %d request(s)\n%s", cmd, decision, len(reqs), reason)
		}
	}
	// A read: nothing said, nothing sent.
	if decision, _, reqs = e.hook(t, "kubectl get pods -n "+ns); decision != "" || len(reqs) != 0 {
		t.Errorf("get pods: %q, %d request(s)", decision, len(reqs))
	}
	if n, err := e.adminCS.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err != nil || n.DeletionTimestamp != nil {
		t.Fatalf("the namespace was touched: %v", err)
	}
}
