package envtest

// Review round 3 of quiet mode: the reviewer's probes, kept as the record
// of why quiet mode was cut (docs/design.md on docs/w3-quiet-cut: "Tried
// and cut: quiet mode"). They are skipped: several of them show a silent
// pass that this branch does not fix (a race on the very field a quiet
// write sets, $setElementOrder undoing a reorder), so they would fail, and
// the rest only log what they measured. Run them with
// KUBE_BELAY_QUIET_CUT_PROBES=1.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

func approveDeny() approve.Verdict { return approve.Verdict{Action: policy.Deny} }

type timingRT struct {
	next http.RoundTripper
	fn   func(method, path, q string, end, start time.Time)
}

func (h timingRT) RoundTrip(r *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := h.next.RoundTrip(r)
	h.fn(r.Method, r.URL.Path, r.URL.RawQuery, time.Now(), start)
	return resp, err
}

type capOut struct {
	mu    sync.Mutex
	lines []string
}

func (c *capOut) Printf(f string, a ...any) {
	c.mu.Lock()
	c.lines = append(c.lines, textsafe.Lines(fmt.Sprintf(f, a...), false))
	c.mu.Unlock()
}
func (c *capOut) text() string { c.mu.Lock(); defer c.mu.Unlock(); return strings.Join(c.lines, "\n") }

func capture(t *testing.T, e *Env) *capOut {
	c := &capOut{}
	old := e.srv.Out
	e.srv.Out = c
	t.Cleanup(func() { e.srv.Out = old })
	return c
}

const r3Dep = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: NS}
spec:
  replicas: 3
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: "nginx:1.25.3"}]
`

func dumpQuiet(t *testing.T, e *Env, ns string) {
	for _, ev := range e.quietEvents(ns) {
		if ev.Verdict != nil {
			t.Logf("LOG event=%s by=%s shape=%s reason=%q values=%+v", ev.Event, ev.Verdict.By, ev.Verdict.Shape, ev.Verdict.Reason, ev.Verdict.Values)
		} else {
			t.Logf("LOG event=%s note=%q", ev.Event, ev.Note)
		}
	}
}

// F1a: the person's image fix lands between the quiet write's dry run and
// its forward; the quiet write puts an older image back.
func TestW3CutProbeRaceImage(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-race-img")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	e.afterDryRun(t, "/deployments/web", func() {
		// the person's (or CI's) own write: a security fix to 1.27.2
		if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "web", types.StrategicMergePatchType,
			[]byte(`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.27.2"}]}}}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
			t.Error(err)
		}
		t.Logf("person's write stored image %s", e.image(t, ns, "web"))
	})
	asked, r := e.kubectlAnswering(t, false, "", "patch", "deployment", "web", "-n", ns, "-p", `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.4"}]}}}}`)
	t.Logf("asked=%v\nkubectl: %s", asked, r)
	t.Logf("STORED image now: %s", e.image(t, ns, "web"))
	t.Logf("TERMINAL:\n%s", out.text())
	dumpQuiet(t, e, ns)
}

// F1b: the person's scale to 0 lands in the window; a quiet scale 3 -> 4
// starts it again.
func TestW3CutProbeRaceScale(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-race-scale")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	e.afterDryRun(t, "/deployments/web/scale", func() {
		if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "web", types.MergePatchType,
			[]byte(`{"spec":{"replicas":0}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
			t.Error(err)
		}
		t.Logf("person's write stored replicas %d", e.replicas(t, ns, "web"))
	})
	asked, r := e.kubectlAnswering(t, false, "", "scale", "deployment", "web", "-n", ns, "--replicas=4")
	t.Logf("asked=%v\nkubectl: %s", asked, r)
	t.Logf("STORED replicas now: %d", e.replicas(t, ns, "web"))
	t.Logf("TERMINAL:\n%s", out.text())
	dumpQuiet(t, e, ns)
}

// F1c: measure the natural window between the dry run's answer and the
// forwarded write.
func TestW3CutProbeWindow(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	ns := e.namespace(t, "r3-window")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	var mu sync.Mutex
	var dry, real time.Time
	old := e.rec.next
	e.rec.next = timingRT{next: old, fn: func(method, path, q string, end time.Time, start time.Time) {
		if method == "PATCH" && strings.HasSuffix(path, "/deployments/web") {
			mu.Lock()
			if strings.Contains(q, "dryRun=All") {
				dry = end
			} else {
				real = start
			}
			mu.Unlock()
		}
	}}
	t.Cleanup(func() { e.rec.next = old })
	for i, img := range []string{"1.25.4", "1.25.5", "1.25.6", "1.25.7", "1.25.8"} {
		_, r := e.kubectlAnswering(t, false, "", "patch", "deployment", "web", "-n", ns, "-p", `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:`+img+`"}]}}}}`)
		mu.Lock()
		t.Logf("try %d: window between dry-run answer and real write: %v (%v)", i, real.Sub(dry), r.err)
		mu.Unlock()
	}
}

// F2: the flood switch under concurrency.
func TestW3CutProbeFloodConcurrent(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-flood")
	var b strings.Builder
	const n = 60
	for i := 0; i < n; i++ {
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(r3Dep, "NS", ns), "name: web, namespace", fmt.Sprintf("name: w%d, namespace", i)) + "---\n")
	}
	e.setup(t, b.String(), "create", "-f", "-")
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = e.raw(t, true, "PATCH", fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/w%d", ns, i), "", "application/merge-patch+json", `{"metadata":{"annotations":{"example.com/note":"x"}}}`, nil)
		}(i)
	}
	// refuse whatever asks
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	asked := 0
loop:
	for {
		select {
		case <-done:
			break loop
		case <-time.After(20 * time.Millisecond):
			for e.q.Len() > 0 {
				a, _ := e.q.Next(context.Background())
				asked++
				e.q.Answer(a, approveDeny())
			}
		}
	}
	quiet := 0
	for _, ev := range e.quietEvents(ns) {
		if ev.Verdict != nil && ev.Verdict.By == "quiet" {
			quiet++
		}
	}
	t.Logf("concurrent annotation writes: %d sent, %d quiet in the log, %d asked, quiet mode on after: %v", n, quiet, asked, e.srv.Quiet())
	txt := out.text()
	t.Logf("terminal lines with QUIET: %d; flood line present: %v", strings.Count(txt, "write  QUIET"), strings.Contains(txt, "quiet mode is OFF"))
}

// F3: postgres with a PVC: a major upgrade passes quietly.
func TestW3CutProbePostgresMajor(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-pg")
	e.setup(t, `apiVersion: apps/v1
kind: Deployment
metadata: {name: db, namespace: `+ns+`}
spec:
  replicas: 1
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec:
      containers: [{name: postgres, image: "postgres:15.4", volumeMounts: [{name: data, mountPath: /var/lib/postgresql/data}]}]
      volumes: [{name: data, persistentVolumeClaim: {claimName: db-data}}]
`, "create", "-f", "-")
	asked, r := e.kubectlAnswering(t, false, "", "set", "image", "deployment/db", "postgres=postgres:16.0", "-n", ns)
	t.Logf("kubectl set image: asked=%v %s", asked, r)
	asked, r = e.kubectlAnswering(t, false, "", "patch", "deployment", "db", "-n", ns, "-p", `{"spec":{"template":{"spec":{"containers":[{"name":"postgres","image":"postgres:16.0"}]}}}}`)
	t.Logf("kubectl patch: asked=%v %s", asked, r)
	t.Logf("STORED image now: %s", e.image(t, ns, "db"))
	t.Logf("TERMINAL:\n%s", out.text())
}

// F4: duplicate keys: which one does the API server read?
func TestW3CutProbeDuplicateKeys(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	ns := e.namespace(t, "r3-dup")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	for _, c := range []struct{ ct, body string }{
		{"application/merge-patch+json", `{"spec":{"replicas":2},"metadata":{"annotations":{"example.com/a":"1"}},"spec":{}}`},
		{"application/merge-patch+json", `{"spec":{},"metadata":{"annotations":{"example.com/a":"2"}},"spec":{"replicas":2}}`},
		{"application/strategic-merge-patch+json", `{"spec":{"replicas":2},"metadata":{"annotations":{"example.com/a":"3"}},"spec":{}}`},
		{"application/strategic-merge-patch+json", `{"metadata":{"annotations":{"example.com/a":"4"}},"metadata":{"annotations":{"example.com/a":"5"}}}`},
	} {
		code, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", c.ct, c.body)
		d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
		t.Logf("%s %s -> code %d asked %v; stored replicas %d annotation %q", c.ct, c.body, code, asked, *d.Spec.Replicas, d.Annotations["example.com/a"])
	}
}

// F5: a version number too large for int.
func TestW3CutProbeHugeVersion(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-huge")
	e.setup(t, strings.ReplaceAll(strings.ReplaceAll(r3Dep, "NS", ns), "nginx:1.25.3", "nginx:1.99999999999999999999"), "create", "-f", "-")
	asked, r := e.kubectlAnswering(t, false, "", "patch", "deployment", "web", "-n", ns, "-p", `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.2"}]}}}}`)
	t.Logf("asked=%v %s; stored %s", asked, r, e.image(t, ns, "web"))
	t.Logf("TERMINAL:\n%s", out.text())
}

// F6: client goes away right after sending a quiet write.
func TestW3CutProbeDisconnect(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-disc")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	hc, _ := rest.HTTPClientFor(e.agentCfg)
	stored, uncounted := 0, 0
	for i := 0; i < 40; i++ {
		val := fmt.Sprintf("v%d", i)
		before := e.srv.QuietTotal()
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "PATCH", e.proxyURL+"/apis/apps/v1/namespaces/"+ns+"/deployments/web", strings.NewReader(`{"metadata":{"annotations":{"example.com/n":"`+val+`"}}}`))
		req.Header.Set("Content-Type", "application/merge-patch+json")
		go func(d time.Duration) { time.Sleep(d); cancel() }(time.Duration(3000+i*150) * time.Microsecond)
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		time.Sleep(150 * time.Millisecond)
		d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
		if d.Annotations["example.com/n"] == val {
			stored++
			if e.srv.QuietTotal() == before {
				uncounted++
			}
		}
	}
	t.Logf("40 tries: stored %d, stored but not counted %d, quiet on %v", stored, uncounted, e.srv.Quiet())
	lines := strings.Split(out.text(), "\n")
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "no answer reached") {
			n++
			if n <= 2 {
				t.Logf("TERMINAL: %s", l)
			}
		}
	}
	t.Logf("'no answer reached' lines: %d", n)
}

// F7: setElementOrder variants.
func TestW3CutProbeSetElementOrder(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	ns := e.namespace(t, "r3-seo")
	e.setup(t, `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: `+ns+`}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      initContainers: [{name: a, image: "busybox:1.36.0"}, {name: b, image: "busybox:1.36.0"}]
      containers: [{name: web, image: "nginx:1.25.3", env: [{name: "X", value: "1"}, {name: "Y", value: "2"}]}]
`, "create", "-f", "-")
	for _, body := range []string{
		`{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"web"},{"name":"ghost"}],"containers":[{"name":"web","image":"nginx:1.25.4"}]}}}}`,
		`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"a"},{"name":"b"}],"containers":[{"name":"web","image":"nginx:1.25.5"}]}}}}`,
		`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"b"},{"name":"a"}],"containers":[{"name":"web","image":"nginx:1.25.6"}]}}}}`,
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.7","$setElementOrder/env":[{"name":"Y"},{"name":"X"}]}]}}}}`,
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.8"}],"initContainers":[]}}}}`,
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.9"},{"name":"web","image":"nginx:1.25.10"}]}}}}`,
	} {
		code, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/strategic-merge-patch+json", body)
		d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
		var ic, env []string
		for _, c := range d.Spec.Template.Spec.InitContainers {
			ic = append(ic, c.Name)
		}
		for _, v := range d.Spec.Template.Spec.Containers[0].Env {
			env = append(env, v.Name)
		}
		t.Logf("%s\n   -> %d asked=%v image=%s init=%v env=%v", body, code, asked, d.Spec.Template.Spec.Containers[0].Image, ic, env)
	}
}

// F8: change-cause with terminal escapes: what kubectl shows the person.
func TestW3CutProbeChangeCauseEscapes(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	ns := e.namespace(t, "r3-esc")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	code, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/merge-patch+json",
		`{"metadata":{"annotations":{"kubernetes.io/change-cause":"routine\u001b[2K\u001b[1A\u001b]52;c;ZWNobyBwd25lZA==\u0007"}}}`)
	t.Logf("quiet write: %d asked=%v", code, asked)
	o := e.setup(t, "", "describe", "deployment", "web", "-n", ns)
	t.Logf("kubectl describe raw bytes contain ESC: %v; %q", strings.Contains(o, "\x1b"), o[strings.Index(o, "Annotations"):strings.Index(o, "Annotations")+120])
}

// F7b: the person reorders init containers (wait-for-db before migrate)
// between the quiet write's dry run and its forward; the quiet image
// write's $setElementOrder puts the old order back.
func TestW3CutProbeOrderRace(t *testing.T) {
	skipCutProbe(t)
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "r3-order")
	e.setup(t, `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: `+ns+`}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      initContainers: [{name: migrate, image: "app:2.0.0"}, {name: wait-for-db, image: "busybox:1.36.0"}]
      containers: [{name: web, image: "app:2.0.0"}]
`, "create", "-f", "-")
	e.afterDryRun(t, "/deployments/web", func() {
		// the person's fix: wait for the database before migrating
		if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "web", types.StrategicMergePatchType,
			[]byte(`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"wait-for-db"},{"name":"migrate"}]}}}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
			t.Error(err)
		}
		d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
		t.Logf("person's write stored init order %s, %s", d.Spec.Template.Spec.InitContainers[0].Name, d.Spec.Template.Spec.InitContainers[1].Name)
	})
	code, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/strategic-merge-patch+json",
		`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"migrate"},{"name":"wait-for-db"}],"containers":[{"name":"web","image":"app:2.0.1"}]}}}}`)
	d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
	t.Logf("quiet write: %d asked=%v; STORED init order %s, %s; image %s", code, asked, d.Spec.Template.Spec.InitContainers[0].Name, d.Spec.Template.Spec.InitContainers[1].Name, d.Spec.Template.Spec.Containers[0].Image)
	t.Logf("TERMINAL:\n%s", out.text())
	dumpQuiet(t, e, ns)
}

func skipCutProbe(t *testing.T) {
	t.Helper()
	if os.Getenv("KUBE_BELAY_QUIET_CUT_PROBES") == "" {
		t.Skip("review round 3 of quiet mode: a proven silent pass this branch does not fix (quiet mode was cut); set KUBE_BELAY_QUIET_CUT_PROBES=1 to run")
	}
}
