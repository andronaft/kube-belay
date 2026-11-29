package envtest

// Wave 3, review round 2 of quiet mode: each proven finding, now a test
// that asks (or is caught). Adapted from the reviewer's scratch tests.

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

const privDep = `apiVersion: apps/v1
kind: Deployment
metadata: {name: hard, namespace: NS}
spec:
  replicas: 2
  selector: {matchLabels: {app: hard}}
  template:
    metadata: {labels: {app: hard}}
    spec:
      containers: [{name: web, image: "nginx:1.25.3", securityContext: {privileged: true}}]
`

func (e *Env) privileged(t *testing.T, ns, name string) bool {
	t.Helper()
	d, err := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sc := d.Spec.Template.Spec.Containers[0].SecurityContext
	return sc != nil && sc.Privileged != nil && *sc.Privileged
}

func (e *Env) harden(t *testing.T, ns string) {
	if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "hard", types.StrategicMergePatchType,
		[]byte(`{"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"privileged":false}}]}}}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
		t.Error(err)
	}
}

// F1: a write that also sends the stored privileged: true (or replicas,
// or a server-side apply) would undo the person's change made between the
// dry run and the write. Each asks now, and the hardening stays.
func TestW3Review2NoRevert(t *testing.T) {
	e := quietEnv(t)
	for _, c := range []struct {
		name, ct, body string
		args           []string
		stdin          string
	}{
		{name: "annotation with privileged", args: []string{"patch", "deployment", "hard", "-p", `{"metadata":{"annotations":{"example.com/note":"routine"}},"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"privileged":true}}]}}}}`}},
		{name: "annotation with replicas", args: []string{"patch", "deployment", "hard", "--type=merge", "-p", `{"metadata":{"annotations":{"example.com/note":"routine"}},"spec":{"replicas":2}}`}},
		{name: "server-side apply with force", args: []string{"apply", "--server-side", "--force-conflicts", "--field-manager=agent", "-f", "-"}},
	} {
		ns := e.namespace(t, "w3r2-"+strings.ReplaceAll(c.name, " ", "-"))
		e.setup(t, strings.ReplaceAll(privDep, "NS", ns), "create", "-f", "-")
		stdin := ""
		if c.args[0] == "apply" {
			stdin = strings.ReplaceAll(strings.Replace(privDep, "metadata: {name: hard, namespace: NS}", "metadata: {name: hard, namespace: NS, annotations: {example.com/a: \"2\"}}", 1), "NS", ns)
		}
		e.afterDryRun(t, "/deployments/hard", func() { e.harden(t, ns) })
		asked, _ := e.kubectlAnswering(t, false, stdin, append(c.args, "-n", ns)...)
		if len(asked) == 0 {
			t.Errorf("%s: not asked", c.name)
		}
		if c.name != "annotation with replicas" && e.privileged(t, ns, "hard") {
			t.Errorf("%s: the hardening was undone", c.name)
		}
		t.Logf("%s: asked %v", c.name, asked)
	}
}

// F1, no hook: one connection loops annotation writes that also send
// privileged: true while the person hardens the Deployment. Every one of
// them asks (refused here), so the hardening stays.
func TestW3Review2NoRevertInALoop(t *testing.T) {
	e := quietEnv(t)
	hc, err := rest.HTTPClientFor(e.agentCfg)
	if err != nil {
		t.Fatal(err)
	}
	for trial := 0; trial < 3; trial++ {
		ns := e.namespace(t, "w3r2-loop-"+string(rune('a'+trial)))
		e.setup(t, strings.ReplaceAll(privDep, "NS", ns), "create", "-f", "-")
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				default:
				}
				body := `{"metadata":{"annotations":{"example.com/heartbeat":"` + time.Now().Format(time.RFC3339Nano) + `"}},"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"privileged":true}}]}}}}`
				req, _ := http.NewRequest("PATCH", e.proxyURL+"/apis/apps/v1/namespaces/"+ns+"/deployments/hard", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/strategic-merge-patch+json")
				if resp, err := hc.Do(req); err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}
		}()
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			for {
				select {
				case <-stop:
					return
				default:
				}
				for e.q.Len() > 0 {
					a, _ := e.q.Next(context.Background())
					e.q.Answer(a, approve.Verdict{Action: policy.Deny})
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
		time.Sleep(200 * time.Millisecond)
		e.harden(t, ns)
		time.Sleep(200 * time.Millisecond)
		close(stop)
		<-done
		<-answered
		for e.q.Len() > 0 {
			a, _ := e.q.Next(context.Background())
			e.q.Answer(a, approve.Verdict{Action: policy.Deny})
		}
		if e.privileged(t, ns, "hard") {
			t.Errorf("trial %d: the hardening was undone", trial)
		}
		if evs := e.quietEvents(ns); len(evs) != 0 {
			t.Errorf("trial %d: %d quiet events", trial, len(evs))
		}
	}
}

// F1, the other side: kubectl set image (its $setElementOrder) now passes
// for an upgrade, and the image changes.
func TestW3Review2SetImageUpgradePasses(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r2-setimage")
	e.setup(t, strings.ReplaceAll(strings.Replace(privDep, ", securityContext: {privileged: true}", "", 1), "NS", ns), "create", "-f", "-")
	asked, r := e.kubectlAnswering(t, true, "", "set", "image", "deployment/hard", "web=nginx:1.25.4", "-n", ns)
	if len(asked) != 0 || r.err != nil || e.image(t, ns, "hard") != "nginx:1.25.4" {
		t.Errorf("asked %v image %s %s", asked, e.image(t, ns, "hard"), r)
	}
}

// F2: annotation keys real tools act on ask.
func TestW3Review2AnnotationsTheToolsReadAsk(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r2-annot")
	e.setup(t, strings.ReplaceAll(privDep, "NS", ns), "create", "-f", "-")
	for _, kv := range []string{"janitor/ttl=5m", "janitor/expires=2026-11-29T12:00:00Z", "litmuschaos.io/chaos=true", "polaris.fairwinds.com/exempt=true", "goldilocks.fairwinds.com/vpa-update-mode=auto", "note=x"} {
		if asked, _ := e.kubectlAnswering(t, false, "", "annotate", "deployment", "hard", kv, "-n", ns); len(asked) != 1 {
			t.Errorf("%s: asked %v", kv, asked)
		}
	}
}

// F3: downgrades, other builds, another major version ask; a higher minor
// number passes even if the tag does not exist (documented).
func TestW3Review2ImageUpgradesOnly(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r2-image")
	e.setup(t, strings.ReplaceAll(strings.Replace(privDep, ", securityContext: {privileged: true}", "", 1), "NS", ns), "create", "-f", "-")
	for _, c := range []struct {
		img  string
		asks bool
	}{{"nginx:1.999", false}, {"nginx:1.0.0", true}, {"nginx:1.999-debug", true}, {"nginx:1.1000-windowsservercore-ltsc2022", true}, {"nginx:2.0", true}} {
		asked, _ := e.kubectlAnswering(t, false, "", "patch", "deployment", "hard", "-n", ns, "-p",
			`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"`+c.img+`"}]}}}}`)
		if (len(asked) > 0) != c.asks {
			t.Errorf("%s: asked %v", c.img, asked)
		}
	}
}

// F4: after an approved scale down, a scale up is bounded against the
// current replicas.
func TestW3Review2ScaleAfterAnApprovedScaleDown(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r2-scale")
	e.setup(t, strings.ReplaceAll(strings.Replace(strings.Replace(privDep, ", securityContext: {privileged: true}", "", 1), "replicas: 2", "replicas: 10", 1), "NS", ns), "create", "-f", "-")
	if asked, _ := e.kubectlAnswering(t, true, "", "scale", "deployment", "hard", "-n", ns, "--replicas=11"); len(asked) != 0 {
		t.Errorf("10 → 11 asked %v", asked)
	}
	if asked, _ := e.kubectlAnswering(t, true, "", "scale", "deployment", "hard", "-n", ns, "--replicas=1"); len(asked) != 1 {
		t.Errorf("11 → 1 asked %v", asked)
	}
	if asked, _ := e.kubectlAnswering(t, false, "", "scale", "deployment", "hard", "-n", ns, "--replicas=20"); len(asked) != 1 {
		t.Errorf("1 → 20 asked %v", asked)
	}
	if n := e.replicas(t, ns, "hard"); n != 1 {
		t.Errorf("replicas %d", n)
	}
}

// F5: an answer too large to compare: the write is counted, the agent gets
// the whole answer, and kube-belay says it could not compare.
func TestW3Review2HugeAnswer(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r2-huge")
	cfg := rest.CopyConfig(e.admin)
	cfg.ContentType = "application/vnd.kubernetes.protobuf"
	cs := kubernetes.NewForConfigOrDie(cfg)
	one := int32(1)
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "big", Namespace: ns},
		Spec: appsv1.DeploymentSpec{Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "big"}},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "big"}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.25.3",
					Env: []corev1.EnvVar{{Name: "BANNER", Value: strings.Repeat("<", 1200*1024)}}}}}}},
	}
	if _, err := cs.AppsV1().Deployments(ns).Create(context.Background(), d, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	before := e.srv.QuietTotal()
	code, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/big", "application/merge-patch+json", `{"metadata":{"annotations":{"example.com/note":"hidden"}}}`)
	got, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "big", metav1.GetOptions{})
	if code != 200 || len(asked) != 0 || got.Annotations["example.com/note"] != "hidden" || e.srv.QuietTotal() != before+1 {
		t.Errorf("code %d asked %v note %q count %d → %d", code, asked, got.Annotations["example.com/note"], before, e.srv.QuietTotal())
	}
	mismatch := false
	for _, ev := range e.quietEvents(ns) {
		mismatch = mismatch || ev.Event == "quiet_mismatch" && strings.Contains(ev.Note, "larger than")
	}
	if !mismatch {
		t.Errorf("no 'not compared' event: %+v", e.quietEvents(ns))
	}
}
