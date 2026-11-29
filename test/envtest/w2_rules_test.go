package envtest

// Wave 2, rule pack A: the new rules against a real kube-apiserver, with the
// real kubectl. envtest runs no controllers, so volumes are made by hand and
// what the controllers would do afterwards is proven on kind
// (test/e2e/scenarios).

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

// volume makes a PersistentVolume with reclaim policy Delete and a claim
// bound to it by name.
func volume(t *testing.T, e *Env, ns, claim, pv string) {
	t.Helper()
	e.setup(t, fmt.Sprintf(`apiVersion: v1
kind: PersistentVolume
metadata: {name: %[3]s}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Delete
  storageClassName: w2
  hostPath: {path: /tmp/%[3]s}
  claimRef: {namespace: %[1]s, name: %[2]s}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: w2
  volumeName: %[3]s
  resources: {requests: {storage: 1Gi}}
`, ns, claim, pv), "apply", "-f", "-")
	t.Cleanup(func() {
		e.setup(t, "", "patch", "pv", pv, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
		e.setup(t, "", "delete", "pv", pv, "--ignore-not-found", "--wait=false")
	})
}

// ask runs kubectl through kube-belay, returns the held request and
// answers no, so every case starts from the same cluster state.
func ask(t *testing.T, e *Env, stdin string, args ...string) *approve.Ask {
	t.Helper()
	ch := e.kubectlAsync(stdin, args...)
	got := make(chan *approve.Ask, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		a, _ := e.q.Next(ctx)
		got <- a
	}()
	select {
	case a := <-got:
		if a == nil {
			t.Fatalf("kubectl %s: no request was held", strings.Join(args, " "))
		}
		e.answer(a, policy.Deny, "")
		wait(t, ch)
		return a
	case r := <-ch:
		t.Fatalf("kubectl %s finished without a held request: %s", strings.Join(args, " "), r)
	}
	return nil
}

func noFinding(t *testing.T, a *approve.Ask, id string) {
	t.Helper()
	for _, f := range a.Findings {
		if f.ID == id {
			t.Errorf("%s should not fire: %s\n%s", id, f.Message, approve.Render(a, false))
		}
	}
}

const w2STS = `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: NS}
spec:
  replicas: 3
  serviceName: db
  persistentVolumeClaimRetentionPolicy: {whenScaled: POLICY, whenDeleted: Retain}
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec:
      containers: [{name: c, image: "postgres:16.2"}]
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        accessModes: [ReadWriteOnce]
        storageClassName: w2
        resources: {requests: {storage: 1Gi}}
`

func TestW2StatefulSetScaleDown(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w2-sts")
	e.setup(t, strings.NewReplacer("NS", ns, "POLICY", "Delete").Replace(w2STS), "apply", "-f", "-")
	volume(t, e, ns, "data-db-2", "w2-sts-pv2")
	volume(t, e, ns, "data-db-1", "w2-sts-pv1")

	// kubectl scale goes through /scale, which carries no StatefulSet.
	a := ask(t, e, "", "scale", "statefulset/db", "-n", ns, "--replicas=2")
	hasFinding(t, a, "KB122", "from 3 to 2", "db-2", "data-db-2", "whenScaled is Delete")
	hasFinding(t, a, "KB102", ns+"/data-db-2 is destroyed", "w2-sts-pv2 (1Gi)", "reclaim policy Delete")
	if !approve.NeedsTypedYes(a) {
		t.Error("a scale-down that destroys data needs the word yes typed")
	}
	if strings.Contains(approve.Render(a, false), "data-db-1") {
		t.Errorf("3 → 2 leaves data-db-1 alone:\n%s", approve.Render(a, false))
	}
	// A patch of the StatefulSet itself, two steps down.
	a = ask(t, e, "", "patch", "statefulset", "db", "-n", ns, "--type=merge", "-p", `{"spec":{"replicas":1}}`)
	hasFinding(t, a, "KB122", "db-1, db-2", "data-db-1, data-db-2")
	if n := strings.Count(approve.Render(a, false), "KB102"); n != 2 {
		t.Errorf("want KB102 for both claims, got %d:\n%s", n, approve.Render(a, false))
	}
	// A scale up says nothing.
	a = ask(t, e, "", "scale", "statefulset/db", "-n", ns, "--replicas=5")
	if len(a.Findings) != 0 {
		t.Errorf("a scale up: %s", findingIDs(a))
	}

	// whenScaled Retain: the claim stays, a warning names the pod.
	ns2 := e.namespace(t, "w2-sts-retain")
	e.setup(t, strings.NewReplacer("NS", ns2, "POLICY", "Retain").Replace(w2STS), "apply", "-f", "-")
	volume(t, e, ns2, "data-db-2", "w2-sts-retain-pv2")
	a = ask(t, e, "", "scale", "statefulset/db", "-n", ns2, "--replicas=2")
	hasFinding(t, a, "KB122", "db-2", "stay (whenScaled is Retain)")
	noFinding(t, a, "KB102")
}

func TestW2WorkloadRules(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w2-work")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	e.setup(t, "", "set", "resources", "deployment/web", "-n", ns, "--limits=memory=512Mi,cpu=1", "--requests=memory=256Mi,cpu=100m")
	ownedPods(t, e, ns, 3)

	// Everyday writes: no finding.
	for _, args := range [][]string{
		{"label", "deployment/web", "-n", ns, "team=a"},
		{"annotate", "deployment/web", "-n", ns, "note=x"},
		{"scale", "deployment/web", "-n", ns, "--replicas=5"},
		{"create", "configmap", "app", "-n", ns, "--from-literal=LOG_LEVEL=info"},
	} {
		if a := ask(t, e, "", args...); len(a.Findings) != 0 {
			t.Errorf("kubectl %s: want no finding, got %s", strings.Join(args, " "), findingIDs(a))
		}
	}

	a := ask(t, e, "", "set", "image", "deployment/web", "-n", ns, "web=nginx:latest")
	hasFinding(t, a, "KB123", "container web runs nginx:latest (tag latest)")
	a = ask(t, e, "", "set", "image", "deployment/web", "-n", ns, "web=nginx")
	hasFinding(t, a, "KB123", "no tag, which means latest")
	a = ask(t, e, "", "set", "image", "deployment/web", "-n", ns, "web=nginx:1.28")
	noFinding(t, a, "KB123")

	a = ask(t, e, "", "set", "resources", "deployment/web", "-n", ns, "--limits=memory=300Mi")
	hasFinding(t, a, "KB124", "memory limit 512Mi → 300Mi", "OOMKilled")
	a = ask(t, e, "", "patch", "deployment", "web", "-n", ns, "--type=json", "-p", `[{"op":"remove","path":"/spec/template/spec/containers/0/resources"}]`)
	hasFinding(t, a, "KB124", "loses its memory limit (was 512Mi)", "loses its cpu request (was 100m)")
	a = ask(t, e, "", "set", "resources", "deployment/web", "-n", ns, "--limits=memory=1Gi")
	noFinding(t, a, "KB124")

	a = ask(t, e, "", "patch", "deployment", "web", "-n", ns, "--type=merge", "-p", `{"spec":{"strategy":{"rollingUpdate":{"maxUnavailable":"100%"}}}}`)
	hasFinding(t, a, "KB125", "deployment/web gets maxUnavailable 100%")

	// An autoscaler owns the replicas.
	e.setup(t, "", "autoscale", "deployment/web", "-n", ns, "--min=2", "--max=10")
	a = ask(t, e, "", "scale", "deployment/web", "-n", ns, "--replicas=20")
	hasFinding(t, a, "KB128", "HorizontalPodAutoscaler web sets the replicas of deployment/web (between 2 and 10)", "3 → 20", "outside its range")

	// A budget that guards the three pods is deleted.
	e.setup(t, "", "create", "pdb", "web", "-n", ns, "--selector=app=web", "--min-available=2")
	a = ask(t, e, "", "delete", "pdb", "web", "-n", ns)
	hasFinding(t, a, "KB127", "deletes PodDisruptionBudget web", "the 3 pod(s) it guards")

	// NetworkPolicy: deny everything for every pod, then for none of them.
	a = ask(t, e, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: lock, namespace: `+ns+`}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
`, "apply", "-f", "-")
	hasFinding(t, a, "KB129", "no incoming and no outgoing traffic for every pod of namespace "+ns+" (3 now)", "DNS")
	a = ask(t, e, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db-only, namespace: `+ns+`}
spec:
  podSelector: {matchExpressions: [{key: app, operator: In, values: [web]}]}
  ingress: [{from: [{podSelector: {matchLabels: {app: web}}}]}]
`, "apply", "-f", "-")
	noFinding(t, a, "KB129")
}

func TestW2StorageClassAndFinalizers(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w2-fin")
	e.setup(t, `apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: w2-default, annotations: {storageclass.kubernetes.io/is-default-class: "true"}}
provisioner: example.com/none
`, "apply", "-f", "-")
	t.Cleanup(func() { e.setup(t, "", "delete", "storageclass", "w2-default", "--ignore-not-found") })
	a := ask(t, e, "", "delete", "storageclass", "w2-default")
	hasFinding(t, a, "KB130", "deletes the default StorageClass w2-default", "stay Pending")
	a = ask(t, e, "", "annotate", "storageclass", "w2-default", "--overwrite", "storageclass.kubernetes.io/is-default-class=false")
	hasFinding(t, a, "KB130", "stops being the default")

	// A claim a pod uses, deleted: it stays Terminating behind
	// kubernetes.io/pvc-protection (set by the API server's admission).
	volume(t, e, ns, "data", "w2-fin-pv")
	e.setup(t, `apiVersion: v1
kind: Pod
metadata: {name: user, namespace: `+ns+`}
spec:
  containers: [{name: c, image: "busybox:1.36.1", volumeMounts: [{name: d, mountPath: /d}]}]
  volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]
`, "apply", "-f", "-")
	// Removing the finalizer of a claim that is not being deleted.
	a = ask(t, e, "", "patch", "pvc", "data", "-n", ns, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
	hasFinding(t, a, "KB126", "removes finalizer kubernetes.io/pvc-protection", "when it is deleted")
	noFinding(t, a, "KB102")

	e.setup(t, "", "delete", "pvc", "data", "-n", ns, "--wait=false")
	if out := e.setup(t, "", "get", "pvc", "data", "-n", ns, "-o", "jsonpath={.metadata.deletionTimestamp}"); out == "" {
		t.Fatal("the claim should be Terminating behind pvc-protection")
	}
	// Deleting the pod that uses it is what really destroys the data.
	a = ask(t, e, "", "delete", "pod", "user", "-n", ns, "--wait=false")
	hasFinding(t, a, "KB102", ns+"/data is destroyed", "already being deleted and only waits for the pods that use it", "w2-fin-pv")
	// So is removing the claim's last finalizer: the delete happens now.
	ch := e.kubectlAsync("", "patch", "pvc", "data", "-n", ns, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
	a = e.next(t)
	hasFinding(t, a, "KB126", "removes the last finalizer (kubernetes.io/pvc-protection", "deleted at once")
	hasFinding(t, a, "KB102", ns+"/data is destroyed", "w2-fin-pv", "used by pod user")
	if !approve.NeedsTypedYes(a) {
		t.Error("removing the last finalizer of a claim with data needs the word yes typed")
	}
	e.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("patch: %s", r)
	}
	if out := e.setup(t, "", "get", "pvc", "-n", ns, "-o", "name"); strings.Contains(out, "data") {
		t.Errorf("the API server should have deleted the claim at once: %q", out)
	}
}
