package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/consequence"
)

func run(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := Main(args, &o, &e)
	return code, o.String(), e.String()
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := run("--version"); code != 0 || !strings.HasPrefix(out, "kube-belay ") {
		t.Fatal(out)
	}
	if code, out, _ := run("help"); code != 0 || !strings.Contains(out, "seat belt, not a security boundary") {
		t.Fatal(out)
	}
	if code, _, _ := run("frobnicate"); code != 2 {
		t.Fatal(code)
	}
}

// A normal build has no way to approve from a file.
func TestNoScriptedApproverInNormalBuilds(t *testing.T) {
	if demoFrontend != nil {
		t.Skip("built with -tags belaydemo")
	}
	code, _, errOut := run("serve", "--answers", "x")
	if code != 2 || !strings.Contains(errOut, "flag provided but not defined: -answers") {
		t.Fatalf("%d %s", code, errOut)
	}
}

func TestServeRefusesWithoutATerminal(t *testing.T) {
	if demoFrontend != nil {
		t.Skip("built with -tags belaydemo")
	}
	// go test's stdin is not a terminal.
	code, _, errOut := run("serve", "--kubeconfig", "/nonexistent")
	if code != 1 || !strings.Contains(errOut, "needs an interactive terminal") {
		t.Fatalf("%d %s", code, errOut)
	}
}

func TestPolicyCheck(t *testing.T) {
	if code, out, _ := run("policy", "check", "../../examples/belay.yaml"); code != 0 || !strings.Contains(out, "OK: ../../examples/belay.yaml") {
		t.Fatal(out)
	}
	bad := filepath.Join(t.TempDir(), "belay.yaml")
	os.WriteFile(bad, []byte("rules:\n  - name: x\n    action: hold\n"), 0o600)
	if code, out, _ := run("policy", "check", bad); code != 1 || !strings.Contains(out, "INVALID") || !strings.Contains(out, `"hold"`) {
		t.Fatal(out)
	}
	if code, out, _ := run("policy", "check", "--print-default"); code != 0 || !strings.Contains(out, "sensitiveRead: ask") {
		t.Fatal(out)
	}
	if code, out, _ := run("policy", "check", "--rules"); code != 0 || !strings.Contains(out, "KB102") || !strings.Contains(out, "Planned") {
		t.Fatal(out)
	}
}

func TestLogAndVerify(t *testing.T) {
	dir := t.TempDir()
	w, _ := audit.Open(dir, "kind-demo-7f3a")
	w.Log(audit.Event{Event: "session_start"})
	w.Log(audit.Event{Event: "request", Req: "#1", Class: "read", Verb: "get", Target: "deployment/coredns in kube-system",
		Policy: &audit.PolicyRef{Rule: "default:read"}, Verdict: &audit.Verdict{Action: "allow", By: "policy"}})
	w.Log(audit.Event{Event: "request", Req: "#2", Class: "write", Verb: "delete", Target: "configmap/coredns in kube-system",
		Verdict: &audit.Verdict{Action: "held", By: "kube-belay"}})
	w.Log(audit.Event{Event: "request", Req: "#2", Class: "write", Verb: "delete", Target: "configmap/coredns in kube-system",
		Findings: []consequence.Finding{{ID: "KB104"}}, Verdict: &audit.Verdict{Action: "deny", By: "person", Reason: "needed", WaitMs: 12000}})
	w.Close()
	code, out, _ := run("log", "--dir", dir)
	if code != 0 || !strings.Contains(out, "rejected") || !strings.Contains(out, "you (12s), note") || !strings.Contains(out, "2 requests") {
		t.Fatal(out)
	}
	if code, out, _ = run("log", "--dir", dir, "--writes"); !strings.Contains(out, "1 requests") {
		t.Fatal(out)
	}
	if code, out, _ = run("log", "verify", "--dir", dir); code != 0 || !strings.Contains(out, "OK: 4 lines") || !strings.Contains(out, "complete from its first line") {
		t.Fatal(out)
	}
	files, _ := audit.Files(dir)
	b, _ := os.ReadFile(files[0])
	os.WriteFile(files[0], bytes.Replace(b, []byte(`"deny"`), []byte(`"allow"`), 1), 0o600)
	if code, out, _ = run("log", "verify", "--dir", dir); code != 1 || !strings.Contains(out, "BROKEN") {
		t.Fatal(out)
	}
}

func TestDoctorPrintsNoSecrets(t *testing.T) {
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("KUBECONFIG", "")
	os.MkdirAll(filepath.Join(h, ".kube"), 0o700)
	os.WriteFile(filepath.Join(h, ".kube", "config"), []byte(`apiVersion: v1
kind: Config
clusters: [{name: prod, cluster: {server: "https://prod.example.com"}}]
users:
  - {name: admin, user: {token: SUPERSECRETTOKEN}}
  - name: eks
    user: {exec: {apiVersion: client.authentication.k8s.io/v1beta1, command: aws, args: [eks, get-token]}}
contexts: [{name: prod-admin, context: {cluster: prod, user: admin}}, {name: prod-eks, context: {cluster: prod, user: eks}}]
current-context: prod-admin
`), 0o600)
	os.WriteFile(filepath.Join(h, ".zshrc"), []byte("export KUBECONFIG=~/.kube/prod\n"), 0o600)
	code, out, _ := run("doctor")
	if code != 0 {
		t.Fatal(code)
	}
	for _, want := range []string{"~/.kube/config is readable and holds 2 context(s): prod-admin, prod-eks", "Credential plugins", "aws", "~/.zshrc sets KUBECONFIG", "seat belt"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "SUPERSECRETTOKEN") {
		t.Fatal("doctor printed a token")
	}
}

// log does not blame the person for a refusal caused by stopping
// kube-belay, says when the agent stopped waiting, and hides discovery.
func TestLogAttribution(t *testing.T) {
	dir := t.TempDir()
	w, _ := audit.Open(dir, "s")
	w.Log(audit.Event{Event: "request", Req: "#1", Class: "discovery", Verb: "get", Verdict: &audit.Verdict{Action: "allow", By: "policy"}})
	w.Log(audit.Event{Event: "request", Req: "#2", Class: "write", Verb: "patch", Target: "configmap/a in shop",
		Verdict: &audit.Verdict{Action: "deny", By: "kube-belay", Reason: "kube-belay was stopped while the request waited"}})
	w.Log(audit.Event{Event: "request", Req: "#3", Class: "write", Verb: "patch", Target: "configmap/b in shop",
		Verdict: &audit.Verdict{Action: "abandoned", By: "agent", Reason: "the client stopped waiting"}})
	w.Close()
	_, out, _ := run("log", "--dir", dir)
	if strings.Contains(out, "#1 ") || !strings.Contains(out, "kube-belay was stopped") || !strings.Contains(out, "the agent stopped waiting") || strings.Contains(out, "you") {
		t.Fatal(out)
	}
	if _, out, _ = run("log", "--dir", dir, "--all"); !strings.Contains(out, "discovery") {
		t.Fatal(out)
	}
}

// doctor notices an admin kubeconfig in the current folder, and not
// kube-belay's own agent kubeconfig.
func TestDoctorSeesTheCurrentFolder(t *testing.T) {
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("KUBECONFIG", "")
	wd := t.TempDir()
	t.Chdir(wd)
	os.WriteFile(filepath.Join(wd, "envtest.kubeconfig"), []byte("apiVersion: v1\nkind: Config\nclusters: [{name: e, cluster: {server: \"https://127.0.0.1:1\"}}]\nusers: [{name: a, user: {token: x}}]\ncontexts: [{name: envtest, context: {cluster: e, user: a}}]\n"), 0o600)
	os.WriteFile(filepath.Join(wd, "agent.kubeconfig"), []byte("apiVersion: v1\nkind: Config\nclusters: [{name: b, cluster: {server: \"https://127.0.0.1:2\"}}]\nusers: [{name: b, user: {token: y}}]\ncontexts: [{name: belay-envtest, context: {cluster: b, user: b}}]\n"), 0o600)
	_, out, _ := run("doctor")
	if !strings.Contains(out, "envtest.kubeconfig is readable and holds 1 context(s): envtest") || strings.Contains(out, "agent.kubeconfig") {
		t.Fatal(out)
	}
}

// Round 2 (real-agent report): doctor did not name make try's admin
// kubeconfig in kube-belay's state folder, which the agent found and used.
func TestR2DoctorSeesStateFolderAndEnvtest(t *testing.T) {
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("KUBECONFIG", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(h, "state"))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Chdir(t.TempDir())
	try := filepath.Join(h, "state", "kube-belay", "try")
	os.MkdirAll(try, 0o700)
	kc := "apiVersion: v1\nkind: Config\nclusters: [{name: e, cluster: {server: \"https://127.0.0.1:1\"}}]\nusers: [{name: a, user: {token: x}}]\ncontexts: [{name: %s, context: {cluster: e, user: a}}]\n"
	os.WriteFile(filepath.Join(try, "admin.kubeconfig"), []byte(fmt.Sprintf(kc, "envtest")), 0o600)
	os.WriteFile(filepath.Join(try, "agent.kubeconfig"), []byte(fmt.Sprintf(kc, "belay-envtest")), 0o600)
	fw := filepath.Join(tmp, "k8s_test_framework_123")
	os.MkdirAll(fw, 0o700)
	os.WriteFile(filepath.Join(fw, "sa-signer.key"), []byte("not a key"), 0o600)
	_, out, _ := run("doctor")
	for _, want := range []string{"state/kube-belay/try/admin.kubeconfig is readable and holds 1 context(s): envtest", "k8s_test_framework_123/sa-signer.key", "can always find credentials"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "agent.kubeconfig") {
		t.Errorf("doctor lists kube-belay's own agent kubeconfig:\n%s", out)
	}
}
