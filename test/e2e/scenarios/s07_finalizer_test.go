package scenarios

import (
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/andronaft/kube-belay/internal/policy"
)

const gadgetCRD = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: gadgets.e2e.kube-belay.dev}
spec:
  group: e2e.kube-belay.dev
  scope: Namespaced
  names: {plural: gadgets, singular: gadget, kind: Gadget}
  versions:
    - name: v1
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
`

func replaceNS(s, ns string) string { return strings.ReplaceAll(s, "NS", ns) }

// Scenario 7: a custom resource whose finalizer never completes (no
// controller runs for it, as when an operator was uninstalled first).
// This is the same on envtest and kind: no controller acts on it either way.
func TestGapCustomResourceStuckFinalizer(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "e2e-cr")
	e.admin(t, gadgetCRD, "apply", "-f", "-")
	e.admin(t, "", "wait", "crd/gadgets.e2e.kube-belay.dev", "--for=condition=Established", "--timeout=30s")
	e.apply(t, ns, `apiVersion: e2e.kube-belay.dev/v1
kind: Gadget
metadata: {name: g, namespace: NS, finalizers: [e2e.kube-belay.dev/never]}
spec: {size: 1}
`)
	gvr := schema.GroupVersionResource{Group: "e2e.kube-belay.dev", Version: "v1", Resource: "gadgets"}
	t.Cleanup(func() {
		e.adminTry("", "-n", ns, "patch", "gadget", "g", "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
	})

	ch := e.agentAsync("", "delete", "gadget", "g", "-n", ns, "--wait=false")
	a := e.B.next(t)
	p := prompt(a)
	claim(t, "delete gadget g (finalizer e2e.kube-belay.dev/never): findings %q\n%s", findingIDs(a), p)
	msg, _, ok := finding(a, "KB108")
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("delete: %s", r)
	}
	time.Sleep(2 * time.Second)
	o, err := e.Dyn.Resource(gvr).Namespace(ns).Get(bg, "g", none)
	if err != nil || o.GetDeletionTimestamp() == nil {
		t.Fatalf("the gadget should stay Terminating: %v", err)
	}
	saw(t, "gadget g stays Terminating (deletionTimestamp %s, finalizers %v): nothing will finish it", o.GetDeletionTimestamp(), o.GetFinalizers())
	if !ok || !strings.Contains(msg, "e2e.kube-belay.dev/never") {
		t.Errorf("KB108 should name the finalizer: %q\n%s", msg, p)
	}
	// Closed in wave 2 (was gap unknown-cr-delete): the prompt says that
	// kube-belay does not know what deleting a Gadget does.
	if m, sev, ok := finding(a, "KB155"); !ok || sev != "high" || !strings.Contains(m, "does not know what a gadget.e2e.kube-belay.dev does") {
		t.Errorf("KB155 (high) should say kube-belay does not know what deleting a Gadget does: %q %s\n%s", m, sev, p)
	}

	// Removing the finalizer: the object goes at once, without what the
	// finalizer was there to do.
	ch = e.agentAsync("", "patch", "gadget", "g", "-n", ns, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
	a = e.B.next(t)
	p = prompt(a)
	claim(t, "patch gadget g finalizers → null: findings %q\n%s", findingIDs(a), p)
	// Closed in wave 2 (was gap finalizer-removal: no finding).
	if m, sev, ok := finding(a, "KB126"); !ok || sev != "high" || !strings.Contains(m, "removes the last finalizer (e2e.kube-belay.dev/never)") || !strings.Contains(m, "deleted at once") {
		t.Errorf("KB126 (high) should say the gadget is deleted at once: %q %s\n%s", m, sev, p)
	}
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("patch: %s", r)
	}
	eventually(t, 20*time.Second, "the gadget is deleted once its finalizer is removed", func() (bool, string) {
		_, err := e.Dyn.Resource(gvr).Namespace(ns).Get(bg, "g", none)
		return notFound(err), ""
	})
	saw(t, "with the finalizer removed, gadget g was deleted at once")
}
