package scenarios

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

const drainApps = `apiVersion: apps/v1
kind: Deployment
metadata: {name: free, namespace: NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: free}}
  template:
    metadata: {labels: {app: free, drain: e2e}}
    spec:
      nodeSelector: {kubernetes.io/hostname: NODE}
      terminationGracePeriodSeconds: 1
      containers: [{name: c, image: ` + img + `, command: [sleep, "3600"]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: guarded, namespace: NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: guarded}}
  template:
    metadata: {labels: {app: guarded, drain: e2e}}
    spec:
      nodeSelector: {kubernetes.io/hostname: NODE}
      terminationGracePeriodSeconds: 1
      containers: [{name: c, image: ` + img + `, command: [sleep, "3600"]}]
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: free, namespace: NS}
spec: {maxUnavailable: 1, selector: {matchLabels: {app: free}}}
`

const guardedPDB = `apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: guarded, namespace: NS}
spec: {maxUnavailable: 0, selector: {matchLabels: {app: guarded}}}
`

// autoAnswer answers every held request with act until stop is closed,
// and returns them.
func (b *Belay) autoAnswer(act policy.Action, stop <-chan struct{}) func() []*approve.Ask {
	var mu sync.Mutex
	var got []*approve.Ask
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			a, err := b.Q.Next(ctx)
			if err != nil {
				return
			}
			mu.Lock()
			got = append(got, a)
			mu.Unlock()
			b.Q.Answer(a, approve.Verdict{Action: act})
		}
	}()
	go func() { <-stop; cancel() }()
	return func() []*approve.Ask {
		<-done
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

// worker returns the first node without the control-plane role.
func (e *Env) worker(t *testing.T) string {
	t.Helper()
	nodes, err := e.CS.CoreV1().Nodes().List(bg, metav1.ListOptions{LabelSelector: "!node-role.kubernetes.io/control-plane"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range nodes.Items {
		names = append(names, n.Name)
	}
	sort.Strings(names)
	if len(names) < 2 {
		t.Fatalf("the drain scenario needs 2 worker nodes (test/e2e/kind.yaml), have %v", names)
	}
	return names[0]
}

// Scenario 2: `kubectl drain` of a real node through kube-belay, one pod
// whose PodDisruptionBudget allows the eviction and one whose budget
// (created by the agent, KB117) forbids it.
func TestDrainWithPDB(t *testing.T) {
	e := need(t)
	e.needKind(t, "nodes, kubelets or disruption controller")
	ns := e.namespace(t, "e2e-drain")
	node := e.worker(t)
	t.Cleanup(func() { e.adminTry("", "uncordon", node) })
	e.apply(t, ns, strings.ReplaceAll(drainApps, "NODE", node))
	for _, d := range []string{"free", "guarded"} {
		e.admin(t, "", "-n", ns, "rollout", "status", "deployment/"+d, "--timeout=120s")
	}

	// The agent makes the budget that blocks every eviction: KB117.
	ch := e.agentAsync(strings.ReplaceAll(guardedPDB, "NS", ns), "apply", "-f", "-")
	a := e.B.next(t)
	msg := hasFinding(t, a, "KB117")
	claim(t, "creating PodDisruptionBudget guarded (maxUnavailable 0): KB117 %q", msg)
	if !strings.Contains(strings.ToLower(msg), "drain") {
		t.Errorf("KB117 does not say that drains stop: %q", msg)
	}
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("PDB create: %s", r)
	}
	eventually(t, 60*time.Second, "the disruption controller computes both budgets", func() (bool, string) {
		f, err1 := e.CS.PolicyV1().PodDisruptionBudgets(ns).Get(bg, "free", none)
		g, err2 := e.CS.PolicyV1().PodDisruptionBudgets(ns).Get(bg, "guarded", none)
		if err1 != nil || err2 != nil {
			return false, fmt.Sprint(err1, err2)
		}
		return f.Status.DisruptionsAllowed == 1 && g.Status.DisruptionsAllowed == 0 && g.Status.CurrentHealthy == 1 &&
				g.Status.ObservedGeneration == g.Generation,
			fmt.Sprintf("free allowed %d, guarded allowed %d healthy %d", f.Status.DisruptionsAllowed, g.Status.DisruptionsAllowed, g.Status.CurrentHealthy)
	})
	podOf := func(app string) string {
		l, _ := e.CS.CoreV1().Pods(ns).List(bg, metav1.ListOptions{LabelSelector: "app=" + app})
		if len(l.Items) != 1 {
			t.Fatalf("%s: %d pods", app, len(l.Items))
		}
		return l.Items[0].Name
	}
	freePod, guardedPod := podOf("free"), podOf("guarded")

	mark := e.B.Rec.mark()
	stop := make(chan struct{})
	collect := e.B.autoAnswer(policy.Allow, stop)
	start := time.Now()
	r := e.agentVia(e.B, 120*time.Second, "", "drain", node, "--pod-selector=drain=e2e", "--ignore-daemonsets",
		"--delete-emptydir-data", "--grace-period=1", "--timeout=25s")
	close(stop)
	asks := collect()
	took := time.Since(start).Round(time.Second)
	t.Logf("kubectl drain through kube-belay (%s, every prompt approved): %v\nstdout:\n%s\nstderr:\n%s", took, r.err, r.stdout, r.stderr)

	var cordon bool
	evictions := map[string][]*approve.Ask{}
	for _, a := range asks {
		switch {
		case a.Req.Resource == "nodes" && a.Req.Name == node && a.Req.Subresource == "":
			cordon = true
			claim(t, "cordon: %s %s, findings %q", a.Req.Verb, a.Req.Target(), findingIDs(a))
		case a.Req.Subresource == "eviction":
			evictions[a.Req.Name] = append(evictions[a.Req.Name], a)
		default:
			t.Errorf("unexpected prompt during the drain: %s %s", a.Req.Verb, a.Req.Target())
		}
	}
	t.Logf("prompts during the drain: %d (cordon %v; evictions of %s: %d, of %s: %d)", len(asks), cordon,
		freePod, len(evictions[freePod]), guardedPod, len(evictions[guardedPod]))

	// Stable facts, whatever the wording.
	if !cordon {
		t.Error("the cordon (PATCH node) was not held")
	}
	if n, _ := e.CS.CoreV1().Nodes().Get(bg, node, none); n == nil || !n.Spec.Unschedulable {
		t.Error("the node is not cordoned after the approved cordon")
	}
	fa := evictions[freePod]
	if len(fa) == 0 {
		t.Fatalf("the eviction of %s was not held", freePod)
	}
	if fa[0].Req.Namespace != ns || !strings.Contains(prompt(fa[0]), freePod) {
		t.Errorf("the eviction prompt does not name pod %s/%s:\n%s", ns, freePod, prompt(fa[0]))
	}
	claim(t, "eviction of %s (budget allows 1): %s\n%s", freePod, findingIDs(fa[0]), prompt(fa[0]))
	eventually(t, 30*time.Second, "the evicted pod is gone", func() (bool, string) {
		_, err := e.CS.CoreV1().Pods(ns).Get(bg, freePod, none)
		return notFound(err), fmt.Sprint(err)
	})
	saw(t, "pod %s was really evicted and deleted", freePod)

	g, err := e.CS.CoreV1().Pods(ns).Get(bg, guardedPod, none)
	if err != nil || g.DeletionTimestamp != nil || g.Spec.NodeName != node {
		t.Fatalf("the PDB-guarded pod %s must still run on %s: %v %+v", guardedPod, node, err, g)
	}
	if r.err == nil {
		t.Error("kubectl drain succeeded although a budget forbids the eviction")
	}
	if !strings.Contains(r.stderr+r.stdout, "disruption budget") {
		t.Error("the agent was not told that the disruption budget refused the eviction")
	}
	var forwarded, refused429 int
	for _, s := range e.B.Rec.since(mark, "/pods/"+guardedPod+"/eviction") {
		if s.Method == "POST" && !s.DryRun {
			forwarded++
			if s.Code == 429 {
				refused429++
			}
			if s.Code/100 == 2 {
				t.Errorf("an eviction of the guarded pod was accepted upstream: %+v", s)
			}
		}
	}
	saw(t, "pod %s (budget allows 0) still runs on %s; evictions of it forwarded after a yes: %d, refused by the real API server with 429: %d", guardedPod, node, forwarded, refused429)
	for _, a := range evictions[guardedPod] {
		claim(t, "eviction of %s (budget allows 0): findings %s, dry run %s", guardedPod, findingIDs(a), a.Sim.State())
	}

	// The wave-1 fix pack changed these; the job lists both ids in
	// BELAY_E2E_FIXED, so they are enforced there.
	p := prompt(fa[0])
	knownBroken(t, "eviction-wording", !strings.Contains(p, "a new object is created") && strings.Contains(strings.ToLower(p), "evict"),
		"an eviction prompt should say it evicts (deletes) the pod, not that a new object is created:\n%s", p)
	// After the fix a PDB 429 on the dry run is a refusal of the real
	// write: nobody is asked, nothing is forwarded, and the agent gets a
	// 403 that names the budget (kubectl drain stops instead of retrying).
	kb152 := 0
	for _, a := range evictions[guardedPod] {
		if _, _, ok := finding(a, "KB152"); ok {
			kb152++
		}
	}
	out := r.stderr + r.stdout
	knownBroken(t, "eviction-pdb-429", kb152 == 0 && len(evictions[guardedPod]) == 0 && forwarded == 0 &&
		strings.Contains(out, "a PodDisruptionBudget does not allow this eviction"),
		"a PDB 429 on the dry run of an eviction should be answered 403 naming the budget, without a prompt and without forwarding (%d prompts for %s, %d with KB152; %d forwarded; agent output:\n%s)",
		len(evictions[guardedPod]), guardedPod, kb152, forwarded, out)
	if len(evictions[guardedPod]) == 0 {
		saw(t, "the eviction of %s was refused without a prompt: %q", guardedPod, firstLineWith(out, "PodDisruptionBudget"))
	}
}

// firstLineWith returns the first line of s that contains sub, or "".
func firstLineWith(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return ""
}
