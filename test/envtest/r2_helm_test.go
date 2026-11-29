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
// prompt with yes, and returns the prompts it saw and helm's output.
func (e *Env) helmRun(t *testing.T, args ...string) ([]string, string, error) {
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
				line := a.Req.Verb + " " + a.Req.Target()
				for _, f := range a.Findings {
					if f.ID == "KB154" {
						line += " [KB154: " + f.Message + "]"
					}
				}
				asked = append(asked, line)
				if a.Quiet != "" {
					line += " [quiet asked: " + a.Quiet + "]"
				}
				e.q.Answer(a, approve.Verdict{Action: policy.Allow})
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
//
// Round 4 (R4-C1): each record create (install, upgrade, rollback) is
// asked on its own, with the objects and hooks it lists (KB154); Helm's
// status rewrites of records still pass on the grant.
//
// Wave 2: a record create that follows a stored revision is compared with
// it, and one that gives Helm nothing new to manage or run is info and
// passes on the grant too. A forged one that adds an object is still asked
// (TestR4ForgedHelmRecord, TestW2HelmUpgradeThatAddsAnObject).
func TestR2HelmPromptCounts(t *testing.T) {
	e := need(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	for _, quiet := range []bool{false, true} {
		ns := "r2-helm"
		if quiet {
			ns = "r2-helm-q"
		}
		e.srv.SetQuiet(quiet)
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
			{"rollback", "web2", "1", "-n", ns},
			{"uninstall", "web2", "-n", ns},
		} {
			mark := e.rec.mark()
			asked, out, err := e.helmRun(t, args...)
			if args[0] != "rollback" {
				total += len(asked)
			}
			t.Logf("quiet=%v helm %s: %d prompt(s): %q", quiet, args[0], len(asked), asked)
			if err != nil {
				t.Fatalf("helm %s: %v\n%s", args[0], err, out)
			}
			creates := 0
			for _, a := range asked {
				if !strings.Contains(a, "secret/sh.helm.release.v1.") {
					continue
				}
				if !strings.HasPrefix(a, "create ") {
					t.Errorf("a release record write other than its create was asked after the release was approved: %s", a)
					continue
				}
				creates++
				if !strings.Contains(a, "[KB154: ") || !strings.Contains(a, "Deployment web2-mychart") || !strings.Contains(a, "hooks: test: Pod web2-mychart-test-connection") {
					t.Errorf("the record create's box does not list the chart's objects and hooks: %s", a)
				}
			}
			// Wave 2: only the install's record is asked. The records an
			// upgrade and a rollback create list the same objects and
			// hooks as the stored revision before them (KB154 info), so
			// they pass on the release grant.
			if want := map[string]int{"install": 1}[args[0]]; creates != want {
				t.Errorf("helm %s: %d record create(s) asked, want %d", args[0], creates, want)
			}
			// Every write that reached the API server was asked, passed
			// quietly, or was a release record.
			for _, w := range e.rec.writes(mark) {
				if strings.Contains(w.Path, "/secrets/") && !strings.Contains(w.Path, "sh.helm.release.v1.web2.") {
					t.Errorf("a Secret that is not a release record was written: %s %s", w.Method, w.Path)
				}
			}
		}
		e.srv.SetQuiet(false)
		t.Logf("quiet=%v: %d prompts for install, upgrade and uninstall", quiet, total)
		// Measured on 29.11.2026 with Helm 4.3.1: 11 (install 5, upgrade 2,
		// uninstall 4), the same in quiet mode (Helm 4's server-side apply
		// asks). Until wave 3 [r] made it 10
		// outside quiet mode (the install's Service passed on it); 12 and
		// 11 after round 4, 10 and 9 before it, when every record create
		// passed on the grant unseen (R4-C1), and 21 on 5b49737. The
		// three deletes of uninstall, the creates and the install's record
		// are always asked.
		// In quiet mode also 11 since review round 2 of quiet mode: Helm 4
		// writes with server-side apply, which quiet mode always asks (it
		// was 10, the upgrade's scale up passing).
		limit := 11
		if total > limit {
			t.Errorf("quiet=%v: %d prompts, want at most %d", quiet, total, limit)
		}
	}
}
