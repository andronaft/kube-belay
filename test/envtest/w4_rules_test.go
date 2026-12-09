package envtest

// KB118, KB132 and KB134 against a real kube-apiserver and the real kubectl.
// envtest runs no controllers and no kubelet, so a cordon is a patch of a
// Node object and the pods a NetworkPolicy selects are created by hand.

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/approve"
)

func findingSev(a *approve.Ask, id string) string {
	for _, f := range a.Findings {
		if f.ID == id {
			return string(f.Severity)
		}
	}
	return ""
}

func TestW4RemovedAndGuardrails(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w4-rm")
	e.setup(t, strings.ReplaceAll(`apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: nginx:1.27
        ports: [{name: http, containerPort: 8080}, {containerPort: 9090}]
      - name: sidecar
        image: busybox:1.36
`, "NS", ns), "apply", "-f", "-")

	a := ask(t, e, "", "patch", "deployment", "web", "-n", ns, "--type=json", "-p",
		`[{"op":"remove","path":"/spec/template/spec/containers/1"}]`)
	hasFinding(t, a, "KB118", "container sidecar is removed", "on the next rollout that process stops")
	if findingSev(a, "KB118") != "high" {
		t.Errorf("a removed container is high, got %s\n%s", findingSev(a, "KB118"), approve.Render(a, false))
	}

	a = ask(t, e, "", "patch", "deployment", "web", "-n", ns, "--type=json", "-p",
		`[{"op":"remove","path":"/spec/template/spec/containers/0/ports/0"}]`)
	hasFinding(t, a, "KB118", "named port http (containerPort 8080)", "container web")
	if findingSev(a, "KB118") != "warn" {
		t.Errorf("a removed named port is a warning, got %s\n%s", findingSev(a, "KB118"), approve.Render(a, false))
	}

	a = ask(t, e, "", "set", "image", "deployment/web", "-n", ns, "web=nginx:1.28")
	noFinding(t, a, "KB118")

	e.setup(t, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db, namespace: `+ns+`}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {app: web}}}]}]
`, "apply", "-f", "-")
	ownedPods(t, e, ns, 3)
	a = ask(t, e, "", "delete", "networkpolicy", "db", "-n", ns)
	hasFinding(t, a, "KB132", "deletes NetworkPolicy db", "the 3 pod(s) its selector matches now", "another policy still covers")
	if findingSev(a, "KB132") != "high" {
		t.Errorf("a deleted NetworkPolicy is high, got %s", findingSev(a, "KB132"))
	}

	e.setup(t, "", "label", "namespace", ns, "pod-security.kubernetes.io/enforce=restricted")
	a = ask(t, e, "", "label", "namespace", ns, "pod-security.kubernetes.io/enforce=privileged", "--overwrite")
	hasFinding(t, a, "KB132", "pod-security.kubernetes.io/enforce restricted → privileged", "can now be admitted")

	node := "w4-worker"
	e.setup(t, "apiVersion: v1\nkind: Node\nmetadata: {name: "+node+"}\n", "apply", "-f", "-")
	t.Cleanup(func() { e.setup(t, "", "delete", "node", node, "--ignore-not-found", "--wait=false") })
	a = ask(t, e, "", "cordon", node)
	hasFinding(t, a, "KB134", "node "+node+" is cordoned", "no new pods")
	if findingSev(a, "KB134") != "high" {
		t.Errorf("a cordon is high, got %s\n%s", findingSev(a, "KB134"), approve.Render(a, false))
	}
	a = ask(t, e, "", "taint", "node", node, "dedicated=db:NoSchedule")
	hasFinding(t, a, "KB134", "dedicated=db:NoSchedule")
	if findingSev(a, "KB134") != "warn" {
		t.Errorf("NoSchedule is a warning, got %s\n%s", findingSev(a, "KB134"), approve.Render(a, false))
	}
	a = ask(t, e, "", "taint", "node", node, "evict=db:NoExecute")
	hasFinding(t, a, "KB134", "evict=db:NoExecute", "are evicted")
	if findingSev(a, "KB134") != "high" {
		t.Errorf("NoExecute is high, got %s", findingSev(a, "KB134"))
	}
	a = ask(t, e, "", "taint", "node", node, "soft=ok:PreferNoSchedule")
	noFinding(t, a, "KB134")

	e.setup(t, "", "cordon", node)
	a = ask(t, e, "", "uncordon", node)
	noFinding(t, a, "KB134")

	a = ask(t, e, "", "delete", "node", node, "--wait=false")
	hasFinding(t, a, "KB134", "deletes node "+node, "not owned by its node")
}
