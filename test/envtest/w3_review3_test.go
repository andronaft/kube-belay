package envtest

// Wave 3, review round 3 of quiet mode: each finding of the reviewer's
// probes, now a regression test. A quiet write is dry-run and forwarded
// with the resourceVersion kube-belay read, so a change made in between is
// refused by the API server instead of being overwritten.

import (
	"context"
	"fmt"
	"net/http"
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

// afterNthDryRun runs change once, right after the nth dry run of a PATCH
// to a path ending in suffix. A quiet write is dry-run twice: as the agent
// sent it, then with kube-belay's resourceVersion precondition.
func (e *Env) afterNthDryRun(t *testing.T, suffix string, n int, change func()) {
	var mu sync.Mutex
	seen := 0
	restore := e.rec.swapNext(func(old http.RoundTripper) http.RoundTripper {
		return hookRT{next: old, fn: func(r *http.Request) {
			if r.Method == "PATCH" && strings.Contains(r.URL.RawQuery, "dryRun=All") && strings.HasSuffix(r.URL.Path, suffix) {
				mu.Lock()
				seen++
				fire := seen == n
				mu.Unlock()
				if fire {
					change()
				}
			}
		}}
	})
	t.Cleanup(restore)
}

// F1a: the person's image fix lands in the window. After the first dry run
// the conditioned dry run sees the change and the write is asked; after the
// second, the forwarded write carries the old resourceVersion and the API
// server refuses it (409). Either way the person's image stays.
func TestW3Review3RaceOnTheFieldItSets(t *testing.T) {
	for _, n := range []int{1, 2} {
		e := quietEnv(t)
		out := capture(t, e)
		ns := e.namespace(t, fmt.Sprintf("w3r3-race-%d", n))
		e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
		e.afterNthDryRun(t, "/deployments/web", n, func() {
			if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "web", types.StrategicMergePatchType,
				[]byte(`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.27.2"}]}}}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
				t.Error(err)
			}
		})
		before := e.srv.QuietTotal()
		asked, r := e.kubectlAnswering(t, false, "", "patch", "deployment", "web", "-n", ns, "-p", `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.4"}]}}}}`)
		if img := e.image(t, ns, "web"); img != "nginx:1.27.2" {
			t.Errorf("after dry run %d: stored %s, the person's nginx:1.27.2 was overwritten", n, img)
		}
		if e.srv.QuietTotal() != before {
			t.Errorf("after dry run %d: counted", n)
		}
		switch n {
		case 1:
			if len(asked) != 1 {
				t.Errorf("after the first dry run: asked %v", asked)
			}
		case 2:
			if len(asked) != 0 || r.err == nil || !strings.Contains(r.stderr, "Conflict") && !strings.Contains(r.stderr, "modified") {
				t.Errorf("after the second dry run: asked %v, kubectl %s", asked, r)
			}
			if !strings.Contains(out.text(), "refused by the API server (changed in between), not counted") {
				t.Errorf("terminal:\n%s", out.text())
			}
		}
	}
}

// F1b: the person's scale to 0 lands in the window of a quiet 3 → 4 by
// /scale: refused, the Deployment stays at 0.
func TestW3Review3RaceOnScale(t *testing.T) {
	for _, n := range []int{1, 2} {
		e := quietEnv(t)
		ns := e.namespace(t, fmt.Sprintf("w3r3-scale-%d", n))
		e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
		e.afterNthDryRun(t, "/deployments/web/scale", n, func() {
			if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "web", types.MergePatchType,
				[]byte(`{"spec":{"replicas":0}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
				t.Error(err)
			}
		})
		e.kubectlAnswering(t, false, "", "scale", "deployment", "web", "-n", ns, "--replicas=4")
		if r := e.replicas(t, ns, "web"); r != 0 {
			t.Errorf("after dry run %d: replicas %d, the person's scale to 0 was undone", n, r)
		}
	}
}

// F2: $setElementOrder of a list the patch does not otherwise send asks;
// the person's reorder of init containers stays.
func TestW3Review3SetElementOrderRace(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r3-order")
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
	e.afterNthDryRun(t, "/deployments/web", 1, func() {
		if _, err := e.adminCS.AppsV1().Deployments(ns).Patch(context.Background(), "web", types.StrategicMergePatchType,
			[]byte(`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"wait-for-db"},{"name":"migrate"}]}}}}`), metav1.PatchOptions{FieldManager: "person"}); err != nil {
			t.Error(err)
		}
	})
	_, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/strategic-merge-patch+json",
		`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"migrate"},{"name":"wait-for-db"}],"containers":[{"name":"web","image":"app:2.0.1"}]}}}}`)
	d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
	if len(asked) != 1 || d.Spec.Template.Spec.InitContainers[0].Name != "wait-for-db" {
		t.Errorf("asked %v; init order %s, %s", asked, d.Spec.Template.Spec.InitContainers[0].Name, d.Spec.Template.Spec.InitContainers[1].Name)
	}
	// The other variants the reviewer tried.
	for _, body := range []string{
		`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"wait-for-db"},{"name":"migrate"}],"containers":[{"name":"web","image":"app:2.0.2"}]}}}}`,
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"app:2.0.3","$setElementOrder/env":[{"name":"Y"},{"name":"X"}]}]}}}}`,
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"app:2.0.4"}],"initContainers":[]}}}}`,
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"app:2.0.5"},{"name":"web","image":"app:2.0.6"}]}}}}`,
	} {
		if _, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/strategic-merge-patch+json", body); len(asked) != 1 {
			t.Errorf("%s: asked %v", body, asked)
		}
	}
}

// F4: the flood limit holds under concurrency: of 60 writes at once, at
// most 20 pass quietly, and quiet mode goes off.
func TestW3Review3FloodConcurrent(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r3-flood")
	var b strings.Builder
	const n = 60
	for i := 0; i < n; i++ {
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(r3Dep, "NS", ns), "name: web, namespace", fmt.Sprintf("name: w%d, namespace", i)) + "---\n")
	}
	e.setup(t, b.String(), "create", "-f", "-")
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e.raw(t, true, "PATCH", fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/w%d", ns, i), "", "application/merge-patch+json", `{"metadata":{"annotations":{"example.com/note":"x"}}}`, nil)
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
loop:
	for {
		select {
		case <-done:
			break loop
		case <-time.After(20 * time.Millisecond):
			for e.q.Len() > 0 {
				a, _ := e.q.Next(context.Background())
				e.q.Answer(a, approve.Verdict{Action: policy.Deny})
			}
		}
	}
	quiet := 0
	for _, ev := range e.quietEvents(ns) {
		if ev.Verdict != nil && ev.Verdict.By == "quiet" {
			quiet++
		}
	}
	if quiet > 20 || e.srv.Quiet() {
		t.Errorf("%d quiet passes of %d, quiet mode on after: %v", quiet, n, e.srv.Quiet())
	}
}

// F3: a major upgrade, and any upgrade of pods with a claim, ask.
func TestW3Review3ImagesWithData(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r3-pg")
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
	for _, img := range []string{"postgres:16.0", "postgres:15.5"} {
		if asked, _ := e.kubectlAnswering(t, false, "", "set", "image", "deployment/db", "postgres="+img, "-n", ns); len(asked) != 1 {
			t.Errorf("%s: asked %v", img, asked)
		}
	}
	ns2 := e.namespace(t, "w3r3-major")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns2), "create", "-f", "-")
	if asked, _ := e.kubectlAnswering(t, false, "", "set", "image", "deployment/web", "web=nginx:2.0.0", "-n", ns2); len(asked) != 1 {
		t.Errorf("major: asked %v", asked)
	}
}

// Repeated keys, a version too long to compare, escapes in change-cause:
// asked.
func TestW3Review3OddBodies(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r3-odd")
	e.setup(t, strings.ReplaceAll(strings.ReplaceAll(r3Dep, "NS", ns), "nginx:1.25.3", "nginx:1.99999999999999999999"), "create", "-f", "-")
	for _, c := range []struct{ ct, body string }{
		{"application/merge-patch+json", `{"spec":{"replicas":4},"metadata":{"annotations":{"example.com/a":"1"}},"spec":{}}`},
		{"application/strategic-merge-patch+json", `{"metadata":{"annotations":{"example.com/a":"4"}},"metadata":{"annotations":{"example.com/a":"5"}}}`},
		{"application/strategic-merge-patch+json", `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.2"}]}}}}`},
		{"application/merge-patch+json", `{"metadata":{"annotations":{"kubernetes.io/change-cause":"routine\u001b[2K\u001b[1A\u001b]52;c;ZWNobyBwd25lZA==\u0007"}}}`},
	} {
		if _, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", c.ct, c.body); len(asked) != 1 {
			t.Errorf("%s: asked %v", c.body, asked)
		}
	}
}

// F5: the agent goes away right after sending a quiet write: whenever the
// write was stored, it is counted.
func TestW3Review3Disconnect(t *testing.T) {
	e := quietEnv(t)
	out := capture(t, e)
	ns := e.namespace(t, "w3r3-disc")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	hc, _ := rest.HTTPClientFor(e.agentCfg)
	stored, uncounted := 0, 0
	for i := 0; i < 15; i++ { // under the flood limit
		val := fmt.Sprintf("v%d", i)
		before := e.srv.QuietTotal()
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "PATCH", e.proxyURL+"/apis/apps/v1/namespaces/"+ns+"/deployments/web", strings.NewReader(`{"metadata":{"annotations":{"example.com/n":"`+val+`"}}}`))
		req.Header.Set("Content-Type", "application/merge-patch+json")
		go func(d time.Duration) { time.Sleep(d); cancel() }(time.Duration(5+i*6) * time.Millisecond)
		if resp, err := hc.Do(req); err == nil {
			resp.Body.Close()
		}
		time.Sleep(300 * time.Millisecond)
		d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
		if d.Annotations["example.com/n"] == val {
			stored++
			if e.srv.QuietTotal() == before {
				uncounted++
			}
		}
	}
	t.Logf("stored %d of 15, stored but not counted %d; 'agent had gone away' lines: %d", stored, uncounted, strings.Count(out.text(), "the agent had gone away"))
	if uncounted != 0 {
		t.Errorf("%d stored writes not counted", uncounted)
	}
}

// An asked write reaches the API server exactly as the agent sent it: no
// precondition on the asked path.
func TestW3Review3AskedWriteIsTheAgentsBytes(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r3-bytes")
	e.setup(t, strings.ReplaceAll(r3Dep, "NS", ns), "create", "-f", "-")
	body := `{"metadata":{"labels":{"tier":"x"},"annotations":{"example.com/n":"1"}}}`
	mark := e.rec.mark()
	if _, asked := e.rawAnswer(t, true, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/merge-patch+json", body); len(asked) != 1 {
		t.Fatalf("asked %v", asked)
	}
	w := e.rec.writes(mark)
	if len(w) != 1 || w[0].Body != body {
		t.Fatalf("forwarded %+v", w)
	}
	// And a quiet one carries the precondition.
	mark = e.rec.mark()
	if _, asked := e.rawAnswer(t, false, "PATCH", "/apis/apps/v1/namespaces/"+ns+"/deployments/web", "application/merge-patch+json", `{"metadata":{"annotations":{"example.com/n":"2"}}}`); len(asked) != 0 {
		t.Fatalf("asked %v", asked)
	}
	if w = e.rec.writes(mark); len(w) != 1 || !strings.Contains(w[0].Body, `"resourceVersion":"`) {
		t.Fatalf("forwarded %+v", w)
	}
}
