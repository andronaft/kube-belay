package envtest

// The v0.5.0 rules against a real kube-apiserver and the real kubectl:
// KB136–KB140, KB144, KB145. No controllers run here, so what a controller
// does after the write is not shown (docs/tested.md).

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

func wantSev(t *testing.T, a *approve.Ask, id, want string) {
	t.Helper()
	if got := findingSev(a, id); got != want {
		t.Errorf("%s is %q, want %q\n%s", id, got, want, approve.Render(a, false))
	}
}

// claimed makes StatefulSet vol with 2 replicas and the claims its
// controller would have made.
func claimed(t *testing.T, e *Env, ns string) {
	t.Helper()
	claim := `{accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}`
	y := `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: vol, namespace: NS}
spec:
  replicas: 2
  serviceName: vol
  selector: {matchLabels: {app: vol}}
  template:
    metadata: {labels: {app: vol}}
    spec: {containers: [{name: db, image: "postgres:17"}]}
  volumeClaimTemplates: [{metadata: {name: data}, spec: ` + claim + `}]
`
	for _, i := range []string{"0", "1"} {
		y += "---\napiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: data-vol-" + i + ", namespace: NS}\nspec: " + claim + "\n"
	}
	e.setup(t, strings.ReplaceAll(y, "NS", ns), "apply", "-f", "-")
}

func TestW6StorageAndJobs(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w6-data")
	e.setup(t, strings.ReplaceAll(`apiVersion: v1
kind: PersistentVolume
metadata: {name: NS-pv}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  hostPath: {path: /tmp/none}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: NS}
spec:
  serviceName: db
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec: {containers: [{name: db, image: "postgres:17"}]}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: backup, namespace: NS}
spec:
  schedule: "0 3 * * *"
  jobTemplate: {spec: {template: {spec: {restartPolicy: Never, containers: [{name: b, image: "busybox:1.36"}]}}}}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: logs, namespace: NS}
spec:
  selector: {matchLabels: {app: logs}}
  template:
    metadata: {labels: {app: logs}}
    spec: {containers: [{name: l, image: "busybox:1.36"}]}
`, "NS", ns), "apply", "-f", "-")
	t.Cleanup(func() { e.setup(t, "", "delete", "pv", ns+"-pv", "--ignore-not-found", "--wait=false") })

	a := ask(t, e, "", "patch", "pv", ns+"-pv", "-p", `{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}`)
	hasFinding(t, a, "KB136", "Retain → Delete")
	wantSev(t, a, "KB136", "high")
	a = ask(t, e, "", "patch", "statefulset", "db", "-n", ns, "-p", `{"spec":{"persistentVolumeClaimRetentionPolicy":{"whenDeleted":"Delete"}}}`)
	hasFinding(t, a, "KB136", "whenDeleted is now Delete")
	// The policy and the scale-down in one write: the new policy counts.
	claimed(t, e, ns)
	a = ask(t, e, "", "patch", "statefulset", "vol", "-n", ns, "-p", `{"spec":{"replicas":1,"persistentVolumeClaimRetentionPolicy":{"whenScaled":"Delete"}}}`)
	hasFinding(t, a, "KB122", "deletes their PersistentVolumeClaim(s) data-vol-1", "whenScaled is Delete")
	e.setup(t, "", "patch", "statefulset", "vol", "-n", ns, "-p", `{"spec":{"persistentVolumeClaimRetentionPolicy":{"whenScaled":"Delete"}}}`)
	a = ask(t, e, "", "patch", "statefulset", "vol", "-n", ns, "-p", `{"spec":{"replicas":1,"persistentVolumeClaimRetentionPolicy":{"whenScaled":"Retain"}}}`)
	hasFinding(t, a, "KB122", "stay (whenScaled is Retain)")
	a = ask(t, e, "", "patch", "cronjob", "backup", "-n", ns, "-p", `{"spec":{"suspend":true}}`)
	hasFinding(t, a, "KB139", "suspends cronjob/backup")
	wantSev(t, a, "KB139", "warn")
	a = ask(t, e, "", "patch", "cronjob", "backup", "-n", ns, "-p", `{"spec":{"schedule":"0 4 * * *"}}`)
	noFinding(t, a, "KB139")
	node := ns + "-node"
	e.setup(t, "apiVersion: v1\nkind: Node\nmetadata: {name: "+node+"}\n", "apply", "-f", "-")
	t.Cleanup(func() { e.setup(t, "", "delete", "node", node, "--ignore-not-found", "--wait=false") })
	a = ask(t, e, "", "patch", "daemonset", "logs", "-n", ns, "-p", `{"spec":{"template":{"spec":{"nodeSelector":{"no-such":"node"}}}}}`)
	hasFinding(t, a, "KB140", "no-such=node", "of the nodes its nodeSelector picked do not")
	wantSev(t, a, "KB140", "high")
}

func TestW6Removed(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w6-rm")
	e.setup(t, strings.ReplaceAll(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: NS}
spec: {rules: [{host: shop.example.com, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}}]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: app, namespace: NS, labels: {w6: "yes"}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: unused, namespace: NS}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: bot, namespace: NS}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ci, namespace: NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects: [{kind: ServiceAccount, name: bot, namespace: NS}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: gears.w6.example.com}
spec:
  group: w6.example.com
  scope: Namespaced
  names: {plural: gears, singular: gear, kind: Gear}
  versions:
  - {name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object}}}
  - {name: v1beta1, served: true, storage: false, schema: {openAPIV3Schema: {type: object}}}
`, "NS", ns), "apply", "-f", "-")
	t.Cleanup(func() {
		e.setup(t, "", "delete", "crd", "gears.w6.example.com", "--ignore-not-found", "--wait=false")
	})
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: corev1.PodSpec{ServiceAccountName: "bot",
		Containers: []corev1.Container{{Name: "c", Image: "nginx:1.27", EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "app"}}}}}}}}
	if _, err := e.adminCS.CoreV1().Pods(ns).Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	// A raw deletecollection, as client-go sends it.
	del := make(chan error, 1)
	go func() {
		del <- e.agentCS.CoreV1().ConfigMaps(ns).DeleteCollection(context.Background(), metav1.DeleteOptions{}, metav1.ListOptions{LabelSelector: "w6=yes"})
	}()
	coll := e.next(t)
	hasFinding(t, coll, "KB138", "app (1 pod(s))")
	e.answer(coll, policy.Deny, "")
	if err := <-del; err == nil {
		t.Error("a rejected deletecollection went through")
	}
	a := ask(t, e, "", "delete", "ingress", "web", "-n", ns)
	hasFinding(t, a, "KB137", "shop.example.com")
	wantSev(t, a, "KB137", "high")
	a = ask(t, e, "", "delete", "configmap", "app", "-n", ns)
	hasFinding(t, a, "KB138", "app (1 pod(s))")
	wantSev(t, a, "KB138", "high")
	a = ask(t, e, "", "delete", "configmap", "unused", "-n", ns)
	noFinding(t, a, "KB138")
	a = ask(t, e, "", "delete", "serviceaccount", "bot", "-n", ns)
	hasFinding(t, a, "KB138", "bot (1 pod(s))", "refuses their tokens")
	a = ask(t, e, "", "delete", "rolebinding", "ci", "-n", ns)
	hasFinding(t, a, "KB145", "ServiceAccount", "ClusterRole view")
	wantSev(t, a, "KB145", "warn")
	a = ask(t, e, "", "patch", "crd", "gears.w6.example.com", "--type=json", "-p", `[{"op":"replace","path":"/spec/versions/1/served","value":false}]`)
	hasFinding(t, a, "KB144", "version v1beta1")
	wantSev(t, a, "KB144", "high")
}
