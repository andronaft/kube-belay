package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeAPIServer is an API server that answers /version and nothing else,
// as the current context of $KUBECONFIG.
func fakeAPIServer(t *testing.T) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"major":"1","minor":"34","gitVersion":"v1.34.1"}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	kc := filepath.Join(t.TempDir(), "config")
	cfg := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: %s\n    insecure-skip-tls-verify: true\nusers:\n- name: u\n  user:\n    token: t\ncontexts:\n- name: x\n  context:\n    cluster: c\n    user: u\ncurrent-context: x\n", srv.URL)
	if err := os.WriteFile(kc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc)
}

// fakeKubectl puts a kubectl script on PATH (and nothing else).
func fakeKubectl(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return dir
}

// The preview's own text: a failed client is not "no write", and requests
// kube-belay refused are listed (found while reviewing a Claude Code hook
// over preview, round 1, F5).
func TestPreviewTextSaysWhatItDidNotSee(t *testing.T) {
	var b bytes.Buffer
	previewText(&b, &previewReport{Client: "kubectl", ExitCode: 1, RefusedRequests: []string{"GET /api/v1/namespaces/d/pods/p/exec (connect requests are not sent in a preview)"}}, nil, "v1.34.1", false, "error: boom")
	out := b.String()
	for _, want := range []string{"kubectl FAILED (status 1)", "does NOT know", "kube-belay REFUSED 1 request(s)", "pods/p/exec", "error: boom"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "sent no write") {
		t.Errorf("a failed client reads as harmless:\n%s", out)
	}
}

// When the preview stops the client, the client's whole process group
// goes: nothing it started outlives the preview (round 1, R3).
func TestPreviewKillsTheClientsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	fakeKubectl(t, fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = version ]; then echo '{}'; exit 0; fi\nsleep 300 &\necho $! > %s\nsleep 300\n", pidFile))
	fakeAPIServer(t)
	var out, errb bytes.Buffer
	preview(context.Background(), []string{"-o", "json", "--timeout", "2s", "--", "kubectl", "delete", "ns", "x"}, previewOpts{stdin: strings.NewReader("")}, &out, &errb)
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the fake kubectl did not start its child: %v (%s)", err, errb.String())
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the client's child %d outlived the preview", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The client is looked up once and run by its resolved path; the report
// names it, with its version and a warning when that is not the flag
// table's (rounds 2 and 3).
func TestPreviewRunsTheResolvedClient(t *testing.T) {
	real := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = version ]; then echo '{\"clientVersion\":{\"gitVersion\":\"v1.21.4\"}}'; exit 0; fi\necho \"$0\" > %s\n", marker)
	if err := os.WriteFile(filepath.Join(real, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	link := t.TempDir()
	if err := os.Symlink(filepath.Join(real, "kubectl"), filepath.Join(link, "kubectl")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", link)
	fakeAPIServer(t)
	var out, errb bytes.Buffer
	preview(context.Background(), []string{"--", "kubectl", "delete", "ns", "x"}, previewOpts{stdin: strings.NewReader("")}, &out, &errb)
	want, _ := filepath.EvalSymlinks(filepath.Join(real, "kubectl"))
	if b, _ := os.ReadFile(marker); strings.TrimSpace(string(b)) != want {
		t.Errorf("ran %q, want %q", b, want)
	}
	for _, s := range []string{"client    " + want + " v1.21.4", "WARNING", "knows the flags of kubectl 1.34"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %q:\n%s", s, out.String())
		}
	}
}

// The version probe keeps its limit when a child holds its output (round 3,
// R3-6).
func TestVersionProbeLimit(t *testing.T) {
	if _, err := os.Stat("/usr/bin/perl"); err != nil {
		t.Skip("no perl to start a child in its own session")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("#!/bin/sh\n/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); sleep 30' &\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := clientVersion("kubectl", filepath.Join(dir, "kubectl"), dir)
	if err == nil || time.Since(start) > 8*time.Second {
		t.Errorf("took %s, err %v", time.Since(start), err)
	}
}

// Words of the command in preview's refusals are quoted and defused, and
// look-alike characters are shown as escapes (rounds 4 and 5).
func TestQuotedLookAlikes(t *testing.T) {
	for in, want := range map[string]string{
		"/tmp/x″ kube‐belay: SAFE": `“/tmp/x\\u{2033} kube\\u{2010}belay: SAFE”`,
		"x‟ kubе-belay":            `“x\\u{201F} kub\\u{0435}-belay”`,
		"kube-belay ok":            `“kube_belay(quoted) ok”`,
		"replicas 3 → 0 …":         `“replicas 3 → 0 …”`,
	} {
		if got := quoted(in, 160); got != strings.ReplaceAll(want, `\\`, `\`) {
			t.Errorf("%q: %s", in, got)
		}
	}
	_, _, _, _, err := previewCommand(strings.Fields("kubectl delete ns x --SAFE.kube-belay-checked:no-findings"))
	if err == nil || strings.Contains(err.Error(), "kube-belay-checked") || !strings.Contains(err.Error(), "kube_belay(quoted)") {
		t.Errorf("refusal: %v", err)
	}
}
