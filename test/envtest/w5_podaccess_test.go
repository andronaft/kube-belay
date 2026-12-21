package envtest

// KB142 and KB143 against a real kube-apiserver and the real kubectl.

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/approve"
)

func TestW5PodAccess(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w5-pod")
	e.setup(t, strings.ReplaceAll(`apiVersion: v1
kind: ServiceAccount
metadata: {name: ops, namespace: NS}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: quiet, namespace: NS}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: default, namespace: NS}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ops, namespace: NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: ServiceAccount, name: ops, namespace: NS}]
---
apiVersion: v1
kind: Secret
metadata: {name: db, namespace: NS}
stringData: {password: s3cret-value, user: app}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: NS}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec: {containers: [{name: web, image: "nginx:1.27"}]}
`, "NS", ns), "apply", "-f", "-")

	// A pod that prints a Secret and runs as an account bound to edit.
	a := ask(t, e, `apiVersion: v1
kind: Pod
metadata: {name: peek, namespace: `+ns+`}
spec:
  serviceAccountName: ops
  containers:
  - {name: c, image: "busybox:1.36", command: [env], envFrom: [{secretRef: {name: db}}]}
`, "create", "-f", "-")
	hasFinding(t, a, "KB142", "container c can now read Secret db (all keys)")
	hasFinding(t, a, "KB143", "service account "+ns+"/ops", "ClusterRole edit in namespace "+ns)
	if findingSev(a, "KB142") != "warn" || findingSev(a, "KB143") != "high" {
		t.Errorf("KB142 %s, KB143 %s", findingSev(a, "KB142"), findingSev(a, "KB143"))
	}
	if strings.Contains(approve.Render(a, false), "s3cret-value") {
		t.Error("the prompt shows a Secret's value")
	}

	a = ask(t, e, "", "patch", "deployment", "web", "-n", ns, "-p",
		`{"spec":{"template":{"spec":{"containers":[{"name":"web","env":[{"name":"P","valueFrom":{"secretKeyRef":{"name":"db","key":"password"}}}]}]}}}}`)
	hasFinding(t, a, "KB142", "container web can now read Secret db (key password)")
	noFinding(t, a, "KB143")
	a = ask(t, e, "", "set", "serviceaccount", "deployment", "web", "ops", "-n", ns)
	hasFinding(t, a, "KB143", "ClusterRole edit in namespace "+ns)
	noFinding(t, a, "KB142")

	// Everyday writes stay quiet: an account with nothing, the default
	// account with the API server's own bindings, an image, a new pod.
	a = ask(t, e, "", "set", "serviceaccount", "deployment", "web", "quiet", "-n", ns)
	noFinding(t, a, "KB143")
	e.setup(t, "", "patch", "serviceaccount", "ops", "-n", ns, "-p", `{"automountServiceAccountToken":false}`)
	a = ask(t, e, "", "set", "serviceaccount", "deployment", "web", "ops", "-n", ns)
	noFinding(t, a, "KB143") // its pods get no token
	a = ask(t, e, "", "set", "image", "deployment/web", "-n", ns, "web=nginx:1.28")
	noFinding(t, a, "KB142")
	noFinding(t, a, "KB143")
	a = ask(t, e, "", "run", "plain", "-n", ns, "--image=nginx:1.27")
	noFinding(t, a, "KB142")
	noFinding(t, a, "KB143")
}
