package scenarios

import (
	"fmt"
	"strings"
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/policy"
)

// slices returns the EndpointSlices of Service svc.
func slices(t *testing.T, e *Env, ns, svc string) []discoveryv1.EndpointSlice {
	t.Helper()
	l, err := e.CS.DiscoveryV1().EndpointSlices(ns).List(bg, metav1.ListOptions{LabelSelector: "kubernetes.io/service-name=" + svc})
	if err != nil {
		t.Fatal(err)
	}
	return l.Items
}

// readyEndpoints counts the ready endpoints of Service svc over all its
// EndpointSlices.
func readyEndpoints(t *testing.T, e *Env, ns, svc string) int {
	t.Helper()
	n := 0
	for _, s := range slices(t, e, ns, svc) {
		for _, ep := range s.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				n++
			}
		}
	}
	return n
}

const clientPod = `apiVersion: v1
kind: Pod
metadata: {name: client, namespace: NS}
spec:
  terminationGracePeriodSeconds: 1
  containers: [{name: c, image: ` + img + `, command: [sleep, "3600"]}]
`

// fetch asks Service web from inside the cluster (as the admin, not through
// kube-belay): the real data path, kube-proxy and DNS included.
func (e *Env) fetch(ns string) run {
	return e.adminTry("", "-n", ns, "exec", "client", "--", "wget", "-q", "-O-", "-T", "3", "http://web/")
}

// Scenario 3: a Service selector change that leaves no pods behind it, and
// a write to the controller's own EndpointSlice.
func TestServiceSelectorToNoPods(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "e2e-svc")
	e.webPods(t, ns)
	if e.Kind {
		e.apply(t, ns, clientPod)
		e.admin(t, "", "-n", ns, "wait", "pod/client", "--for=condition=Ready", "--timeout=90s")
		eventually(t, 60*time.Second, "Service web has 3 ready endpoints", func() (bool, string) {
			n := readyEndpoints(t, e, ns, "web")
			return n == 3, fmt.Sprintf("%d", n)
		})
		eventually(t, 60*time.Second, "a request to Service web works before the change", func() (bool, string) {
			r := e.fetch(ns)
			return r.err == nil && strings.TrimSpace(r.stdout) == "ok", r.String()
		})
		saw(t, "before: Service web has 3 ready endpoints in its EndpointSlice, and wget http://web/ from a pod answers %q", "ok")

		// The mild KB119 case: a label on the slice the controller keeps.
		sl := slices(t, e, ns, "web")
		ch := e.agentAsync("", "label", "endpointslice", sl[0].Name, "-n", ns, "e2e=touched")
		a := e.B.next(t)
		msg, sev, ok := finding(a, "KB119")
		claim(t, "label on the controller's EndpointSlice %s: KB119 %s %q (findings %s)", sl[0].Name, sev, msg, findingIDs(a))
		if !ok || sev != "warn" {
			t.Errorf("a label on the controller-managed slice with pod references should be the mild KB119 (warn), got %q %q\n%s", sev, msg, prompt(a))
		}
		if !strings.Contains(msg, "traffic to Service web goes to") {
			t.Errorf("KB119 does not name where traffic goes: %q", msg)
		}
		e.B.answer(a, policy.Deny, "")
		wait(t, ch)
	}

	ch := e.agentAsync("", "patch", "service/web", "-n", ns, "-p", `{"spec":{"selector":{"app":"nothing"}}}`)
	a := e.B.next(t)
	msg := hasFinding(t, a, "KB113", "selector app=web → app=nothing", "pods behind it: 3 → 0", "traffic to it stops")
	claim(t, "KB113 %q", msg)
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("approved patch failed: %s", r)
	}

	e.needKind(t, "EndpointSlice controller or kube-proxy")
	eventually(t, 30*time.Second, "the EndpointSlices of Service web are empty", func() (bool, string) {
		n := 0
		for _, s := range slices(t, e, ns, "web") {
			n += len(s.Endpoints)
		}
		return n == 0, fmt.Sprintf("%d endpoints", n)
	})
	eventually(t, 30*time.Second, "the Endpoints object of Service web has no addresses", func() (bool, string) {
		ep, err := e.CS.CoreV1().Endpoints(ns).Get(bg, "web", none)
		if err != nil {
			return false, err.Error()
		}
		n := 0
		for _, s := range ep.Subsets {
			n += len(s.Addresses) + len(s.NotReadyAddresses)
		}
		return n == 0, fmt.Sprintf("%d addresses", n)
	})
	eventually(t, 30*time.Second, "a request to Service web fails after the change", func() (bool, string) {
		r := e.fetch(ns)
		return r.err != nil, r.String()
	})
	r := e.fetch(ns)
	saw(t, "after: the EndpointSlices and Endpoints of Service web are empty, and wget http://web/ fails: %s", strings.TrimSpace(r.stderr+r.stdout))
	if pods, _ := e.CS.CoreV1().Pods(ns).List(bg, metav1.ListOptions{LabelSelector: "app=web"}); len(pods.Items) != 3 {
		t.Errorf("the pods should still run (only the Service changed): %d", len(pods.Items))
	}
}
