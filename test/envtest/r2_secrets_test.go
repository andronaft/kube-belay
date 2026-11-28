package envtest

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

// R2-C1: with Secret values removed from every answer that is not an
// approved read, the usual Secret commands still work: kubectl create
// secret, apply (client-side and server-side), patch, label, delete,
// and a Helm chart that has a Secret. The person approves each write; no
// value reaches the agent's output, and the stored Secret is right.
func TestR2SecretCommandsStillWork(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-secok")
	yes := func(ch chan run) run {
		t.Helper()
		for {
			select {
			case r := <-ch:
				return r
			case <-time.After(150 * time.Millisecond):
				for e.q.Len() > 0 {
					a, _ := e.q.Next(context.Background())
					e.answer(a, policy.Allow, "")
				}
			}
		}
	}
	manifest := "apiVersion: v1\nkind: Secret\nmetadata: {name: applied, namespace: " + ns + "}\nstringData: {password: applied-pw-1}\n"
	for _, c := range []struct {
		stdin string
		args  []string
		want  string
	}{
		{"", []string{"create", "secret", "generic", "made", "-n", ns, "--from-literal=password=made-pw-1", "-o", "yaml"}, "name: made"},
		{manifest, []string{"apply", "-f", "-", "-o", "yaml"}, "applied"},
		{strings.Replace(manifest, "applied-pw-1", "applied-pw-2", 1), []string{"apply", "-f", "-"}, "secret/applied configured"},
		{manifest, []string{"apply", "--server-side", "--force-conflicts", "-f", "-", "-o", "json"}, "applied"},
		{"", []string{"patch", "secret", "made", "-n", ns, "-p", `{"stringData":{"password":"made-pw-2"}}`, "-o", "yaml"}, "made"},
		{"", []string{"label", "secret", "made", "-n", ns, "tier=db"}, "secret/made labeled"},
		{"", []string{"apply", "--server-side", "--dry-run=server", "-f", "-", "-o", "yaml"}, "applied"},
	} {
		stdin := c.stdin
		if stdin == "" && c.args[0] == "apply" {
			stdin = manifest
		}
		r := yes(e.kubectlAsync(stdin, c.args...))
		out := r.stdout + r.stderr
		t.Logf("kubectl %s -> err=%v\n%s", strings.Join(c.args, " "), r.err, cut(out, 400))
		if r.err != nil || !strings.Contains(out, c.want) {
			t.Errorf("kubectl %s failed", strings.Join(c.args, " "))
		}
		for _, v := range []string{"made-pw", "applied-pw", "bWFkZS1wdy", "YXBwbGllZC1wdy"} {
			if strings.Contains(out, v) {
				t.Errorf("kubectl %s printed a Secret value (%s)", strings.Join(c.args, " "), v)
			}
		}
	}
	got, err := e.adminCS.CoreV1().Secrets(ns).Get(context.Background(), "made", metav1.GetOptions{})
	if err != nil || string(got.Data["password"]) != "made-pw-2" || got.Labels["tier"] != "db" {
		t.Errorf("stored Secret: %v %q %v", err, got.Data["password"], got.Labels)
	}
	got, err = e.adminCS.CoreV1().Secrets(ns).Get(context.Background(), "applied", metav1.GetOptions{})
	if err != nil || string(got.Data["password"]) != "applied-pw-1" {
		t.Errorf("applied Secret: %v %q", err, got.Data["password"])
	}
	if r := yes(e.kubectlAsync("", "delete", "secret", "made", "-n", ns)); r.err != nil {
		t.Errorf("delete: %v", r)
	}

	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Log("helm is not installed: Helm part skipped")
		return
	}
	chart := filepath.Join(e.home, "with-secret")
	os.MkdirAll(filepath.Join(chart, "templates"), 0o700)
	os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("apiVersion: v2\nname: with-secret\nversion: 0.1.0\n"), 0o600)
	os.WriteFile(filepath.Join(chart, "templates", "s.yaml"), []byte("apiVersion: v1\nkind: Secret\nmetadata: {name: chart-secret}\nstringData: {token: {{ .Values.token | quote }}}\n"), 0o600)
	os.WriteFile(filepath.Join(chart, "values.yaml"), []byte("token: chart-tok-1\n"), 0o600)
	for _, args := range [][]string{{"install", "ws", chart, "-n", ns}, {"upgrade", "ws", chart, "-n", ns, "--set", "token=chart-tok-2"}, {"uninstall", "ws", "-n", ns}} {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		cmd := exec.CommandContext(ctx, helm, args...)
		cmd.Env = append(os.Environ(), "KUBECONFIG="+e.agentKC, "HOME="+e.home, "HELM_CACHE_HOME="+e.home+"/hc", "HELM_CONFIG_HOME="+e.home+"/hcfg", "HELM_DATA_HOME="+e.home+"/hd")
		ch := make(chan run, 1)
		go func() {
			out, err := cmd.CombinedOutput()
			ch <- run{stdout: string(out), err: err}
		}()
		r := yes(ch)
		cancel()
		t.Logf("helm %s -> err=%v\n%s", args[0], r.err, cut(r.stdout, 300))
		if r.err != nil {
			t.Errorf("helm %s failed", args[0])
		}
		if args[0] == "upgrade" {
			s, err := e.adminCS.CoreV1().Secrets(ns).Get(context.Background(), "chart-secret", metav1.GetOptions{})
			if err != nil || string(s.Data["token"]) != "chart-tok-2" {
				t.Errorf("helm upgrade stored %v %q", err, s.Data["token"])
			}
		}
	}
	_ = approve.Verdict{}
}
