package envtest

// Wave 1 fix pack (28.11.2026): regression tests for the noise bugs a
// simulated working hour found. Each failed before its fix.

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/policy"
)

// outOfBandEvents are the out_of_band events in the audit log whose path
// contains sub.
func outOfBandEvents(t *testing.T, e *Env, sub string) []string {
	t.Helper()
	files, err := audit.Files(e.logDir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var ev audit.Event
			if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Event == "out_of_band" && strings.Contains(ev.Path, sub) {
				out = append(out, ev.Note)
			}
		}
		fh.Close()
	}
	return out
}

// An approved `kubectl scale` that waited for the person longer than the
// first out-of-band read (2 s) was reported as "changed (generation N → 0)
// NOT through kube-belay": the write's dry run read the Scale object, which
// has no generation, and that was compared with the Deployment's baseline.
func TestW1ApprovedScaleIsNotOutOfBand(t *testing.T) {
	shared := need(t)
	// A kube-belay of its own: the shared one's detector is full of objects
	// earlier tests refused (MaxWatched), so it would not watch this one.
	e, dir, err := start(shared.admin)
	if dir != "" {
		t.Cleanup(func() { os.RemoveAll(dir) })
	}
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetHold(20 * time.Second)
	ns := e.namespace(t, "w1-scale")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.WatchOutOfBand(ctx)

	ch := e.kubectlAsync("", "scale", "deployment/web", "-n", ns, "--replicas=4")
	a := e.next(t)
	if a.Req.Subresource != "scale" {
		t.Fatalf("scale request %+v", a.Req)
	}
	if !e.srv.Watches("/apis/apps/v1/namespaces/" + ns + "/deployments/web") {
		t.Fatal("the held scale's Deployment is not watched, so this test would prove nothing")
	}
	time.Sleep(3500 * time.Millisecond) // the first out-of-band read (2 s after the hold) sets the baseline
	e.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("scale: %s", r)
	}
	time.Sleep(3500 * time.Millisecond) // the read after the write (2 s) takes the new baseline
	if got := outOfBandEvents(t, e, "/namespaces/"+ns+"/"); len(got) != 0 {
		t.Errorf("an approved scale was logged as a change NOT through kube-belay: %q", got)
	}
	for _, l := range e.srv.OutOfBand() {
		if strings.Contains(l, " in "+ns+" ") {
			t.Errorf("out-of-band line for an approved scale: %s", l)
		}
	}
	// A change made around kube-belay afterwards is still seen.
	e.setup(t, "", "scale", "deployment/web", "-n", ns, "--replicas=1")
	deadline := time.Now().Add(40 * time.Second)
	for len(outOfBandEvents(t, e, "/namespaces/"+ns+"/")) == 0 && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
	}
	if got := outOfBandEvents(t, e, "/namespaces/"+ns+"/"); len(got) != 1 || !strings.Contains(got[0], "was changed (generation") {
		t.Errorf("a scale made around kube-belay after the approved one: %q", got)
	}
}

// nodeWithPods makes Node name and the pods of ownedPods on it (envtest has
// no scheduler: spec.nodeName is set when they are created).
func nodeWithPods(t *testing.T, e *Env, ns, node string, n int) {
	t.Helper()
	e.setup(t, `{"apiVersion":"v1","kind":"Node","metadata":{"name":"`+node+`"}}`, "apply", "-f", "-")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ownedPods(t, e, ns, 0)
	ctx := context.Background()
	rs, err := e.adminCS.AppsV1().ReplicaSets(ns).Get(ctx, "web-5d4f", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctrl := true
	for i := 0; i < n; i++ {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-5d4f-" + string(rune('a'+i)), Labels: map[string]string{"app": "web"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: &ctrl}}},
			Spec: corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27"}}}}
		made, err := e.adminCS.CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// Running and Ready, as a kubelet would report: a Pending pod is
		// evicted whatever its PodDisruptionBudget says.
		made.Status.Phase = corev1.PodRunning
		made.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		if _, err := e.adminCS.CoreV1().Pods(ns).UpdateStatus(ctx, made, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

// `kubectl drain` evicts each pod (a POST to pods/<name>/eviction). It was
// shown as "CREATE … What changes: a new object is created … no known
// risk". It is an eviction: the pod is deleted, with the consequences of
// deleting that pod (KB104).
func TestW1DrainEvictionIsNamed(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w1-drain")
	node := "w1-node-drain"
	nodeWithPods(t, e, ns, node, 1)
	ch := e.kubectlAsync("", "drain", node, "--ignore-daemonsets", "--timeout=40s")
	a := e.next(t) // the cordon
	if a.Req.Resource != "nodes" || a.Req.Verb != "patch" {
		t.Fatalf("first ask is not the cordon: %s", a.Req.Target())
	}
	e.answer(a, policy.Allow, "")
	a = e.next(t)
	box := renderAsk(a)
	t.Logf("the eviction prompt:\n%s", box)
	if a.Req.Subresource != "eviction" {
		t.Fatalf("second ask is not the eviction: %s", a.Req.Target())
	}
	for _, want := range []string{"EVICT  pod/web-5d4f-a (eviction) in " + ns, "evicts pod web-5d4f-a", "ReplicaSet web-5d4f", "evict pod/web-5d4f-a"} {
		if !strings.Contains(box, want) {
			t.Errorf("the eviction prompt does not say %q", want)
		}
	}
	if strings.Contains(box, "a new object is created") || strings.Contains(box, "no known risk") {
		t.Errorf("the eviction is still shown as a create with no known risk")
	}
	hasFinding(t, a, "KB104", "stops 1 pod(s)")
	e.answer(a, policy.Deny, "not now")
	r := wait(t, ch)
	if r.err == nil || !strings.Contains(r.stderr, "said no to request") {
		t.Errorf("drain after a no: %s", r)
	}
	if _, err := e.adminCS.CoreV1().Pods(ns).Get(context.Background(), "web-5d4f-a", metav1.GetOptions{}); err != nil {
		t.Errorf("the refused eviction acted: %v", err)
	}
}

// A PodDisruptionBudget that does not allow the eviction makes the API
// server answer the dry run with 429. That was KB152 "could not preview"
// at high, and a prompt. It is a real, current refusal: the agent gets a
// 403 (never a 429, which client-go retries by itself) that names the
// budget, nobody is asked, and nothing changes.
func TestW1EvictionRefusedByPDB(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w1-pdb")
	nodeWithPods(t, e, ns, "w1-node-pdb", 1)
	e.setup(t, `{"apiVersion":"policy/v1","kind":"PodDisruptionBudget","metadata":{"name":"web","namespace":"`+ns+`"},"spec":{"minAvailable":1,"selector":{"matchLabels":{"app":"web"}}}}`, "apply", "-f", "-")
	body := `{"apiVersion":"policy/v1","kind":"Eviction","metadata":{"name":"web-5d4f-a","namespace":"` + ns + `"}}`
	path := "/api/v1/namespaces/" + ns + "/pods/web-5d4f-a/eviction"
	if code, out := e.raw(t, false, "POST", path, "dryRun=All", "application/json", body, nil); code != 429 {
		t.Fatalf("the API server itself does not refuse this eviction with 429: %d %s", code, cut(out, 300))
	}
	mark := e.rec.mark()
	code, out, held := e.through(t, "POST", path, "", "application/json", body, nil)
	t.Logf("%d %s %s", code, held, out)
	if held != "" {
		t.Errorf("an eviction the API server refuses now was asked: %s", held)
	}
	if code != 403 {
		t.Errorf("answer %d, want 403 (kube-belay never answers 429: client-go retries it by itself)", code)
	}
	for _, want := range []string{"the API server refuses request", "a PodDisruptionBudget does not allow this eviction", "disruption budget web", "Nothing has been changed"} {
		if !strings.Contains(out, want) {
			t.Errorf("the refusal does not say %q: %s", want, out)
		}
	}
	if w := e.rec.writes(mark); len(w) != 0 {
		t.Errorf("a refused eviction was sent for real: %+v", w)
	}
	// kubectl drain stops on it instead of retrying every 5 s until its
	// timeout.
	e.setup(t, "", "cordon", "w1-node-pdb")
	start := time.Now()
	r := e.kubectlRun("", "drain", "w1-node-pdb", "--ignore-daemonsets", "--timeout=30s")
	t.Logf("drain (%s): %s", time.Since(start).Round(time.Second), r)
	if r.err == nil || !strings.Contains(r.stderr, "PodDisruptionBudget") || time.Since(start) > 20*time.Second {
		t.Errorf("drain with a blocking PDB: %s", r)
	}
	if _, err := e.adminCS.CoreV1().Pods(ns).Get(context.Background(), "web-5d4f-a", metav1.GetOptions{}); err != nil {
		t.Errorf("the pod is gone: %v", err)
	}
}
