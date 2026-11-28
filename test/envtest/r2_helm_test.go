package envtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

// helmRun runs one helm command through kube-belay, answering every
// prompt with yes (rest: with [r] where it is offered), and returns the
// prompts it saw and helm's output.
func (e *Env) helmRun(t *testing.T, rest bool, args ...string) ([]string, string, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helm, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+e.agentKC, "HOME="+e.home, "HELM_CACHE_HOME="+e.home+"/hc", "HELM_CONFIG_HOME="+e.home+"/hcfg", "HELM_DATA_HOME="+e.home+"/hd")
	type res struct {
		out []byte
		err error
	}
	done := make(chan res, 1)
	go func() { out, err := cmd.CombinedOutput(); done <- res{out, err} }()
	var asked []string
	for {
		select {
		case r := <-done:
			return asked, string(r.out), r.err
		case <-time.After(100 * time.Millisecond):
			for e.q.Len() > 0 {
				a, _ := e.q.Next(context.Background())
				asked = append(asked, a.Req.Verb+" "+a.Req.Target())
				e.q.Answer(a, approve.Verdict{Action: policy.Allow, Rest: rest && approve.RestAllowed(a)})
			}
		}
	}
}

// Round 2, PR D item 3: one review per Helm command. The real-agent run
// counted 21 prompts for helm install, upgrade and uninstall of `helm
// create`'s chart (ServiceAccount, Service, Deployment), 14 of them Helm's
// release records. Helm's record requests are now covered once the person
// said yes to a request of the same release on the same connection: what
// is left is each command's first record read, the chart's objects and
// every delete.
func TestR2HelmPromptCounts(t *testing.T) {
	e := need(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	for _, rest := range []bool{false, true} {
		ns := "r2-helm"
		if rest {
			ns = "r2-helm-r"
		}
		e.namespace(t, ns)
		dir := filepath.Join(e.home, "charts-"+ns)
		os.MkdirAll(dir, 0o700)
		if out, err := exec.Command(helm, "create", filepath.Join(dir, "mychart")).CombinedOutput(); err != nil {
			t.Fatalf("helm create: %v %s", err, out)
		}
		chart := filepath.Join(dir, "mychart")
		total := 0
		for _, args := range [][]string{
			{"install", "web2", chart, "-n", ns},
			{"upgrade", "web2", chart, "-n", ns, "--set", "replicaCount=2"},
			{"uninstall", "web2", "-n", ns},
		} {
			mark := e.rec.mark()
			asked, out, err := e.helmRun(t, rest, args...)
			total += len(asked)
			t.Logf("rest=%v helm %s: %d prompt(s): %q", rest, args[0], len(asked), asked)
			if err != nil {
				t.Fatalf("helm %s: %v\n%s", args[0], err, out)
			}
			for _, a := range asked {
				if strings.Contains(a, "sh.helm.release.v1.") && !strings.HasPrefix(a, "list") && args[0] != "install" {
					t.Errorf("a release record was asked after the release was approved: %s", a)
				}
			}
			// Every write that reached the API server was either asked, a
			// release record, or (with [r]) a plain kind.
			for _, w := range e.rec.writes(mark) {
				if strings.Contains(w.Path, "/secrets/") && !strings.Contains(w.Path, "sh.helm.release.v1.web2.") {
					t.Errorf("a Secret that is not a release record was written: %s %s", w.Method, w.Path)
				}
			}
		}
		t.Logf("rest=%v: %d prompts for install, upgrade and uninstall", rest, total)
		// Measured on 28.11.2026 with Helm 4.3.1: 10 with y alone and 9 with
		// [r] (on 5b49737 the same test counted 21, and 9 with [r], which
		// then also covered the Deployment and the deletes unseen). The
		// three deletes of uninstall and the Deployment are always asked.
		limit := 10
		if rest {
			limit = 9
		}
		if total > limit {
			t.Errorf("rest=%v: %d prompts, want at most %d", rest, total, limit)
		}
	}
}
