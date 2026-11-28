package envtest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/policy"
)

func TestKubectlVersion(t *testing.T) {
	e := need(t)
	t.Logf("kubectl: %s; proxy %s", e.kubectlVV, e.proxyURL)
	r := e.kubectlRun("", "config", "current-context")
	if strings.TrimSpace(r.stdout) != "belay-envtest" {
		t.Fatalf("agent context: %s", r)
	}
}

// Reads pass; watch streams through (A2).
func TestReadsAndWatchStream(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "reads")
	if r := e.kubectlRun("", "get", "pods", "-n", ns); r.err != nil || !strings.Contains(r.stderr, "No resources found") {
		t.Fatalf("get pods: %s", r)
	}
	if r := e.kubectlRun("", "get", "namespaces"); r.err != nil || !strings.Contains(r.stdout, ns) {
		t.Fatalf("get ns: %s", r)
	}
	if e.q.Len() != 0 {
		t.Fatal("a read was held")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	w, err := e.agentCS.CoreV1().ConfigMaps(ns).Watch(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	time.Sleep(200 * time.Millisecond)
	created := time.Now()
	if _, err := e.adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-w.ResultChan():
		lat := time.Since(created)
		if ev.Type != watch.Added {
			t.Fatalf("event %v", ev.Type)
		}
		if lat > time.Second {
			t.Fatalf("watch event took %v through the proxy", lat)
		}
		t.Logf("A2: watch event through kube-belay after %v", lat)
	case <-ctx.Done():
		t.Fatal("no watch event through the proxy")
	}

	// kubectl get -w streams too.
	ch := e.kubectlAsync("", "get", "configmaps", "-n", ns, "-w", "--request-timeout=4s")
	time.Sleep(1500 * time.Millisecond)
	e.adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "w2"}}, metav1.CreateOptions{})
	r := wait(t, ch)
	if !strings.Contains(r.stdout, "w2") {
		t.Fatalf("kubectl get -w did not stream the new object: %s", r)
	}
}

const cmV1 = `apiVersion: v1
kind: ConfigMap
metadata: {name: app-config, namespace: apply}
data: {max_connections: "1OO", mode: fast}
`

// Client-side apply: create (POST) and update (strategic merge PATCH) are
// held, dry-run, shown with their changes, and the approved bytes are what
// reach the API server. A4: the retry after a late approval sends a
// byte-identical PATCH, so the one-shot grant matches.
func TestClientSideApply(t *testing.T) {
	e := need(t)
	e.namespace(t, "apply")
	mark := e.rec.mark()
	ch := e.kubectlAsync(cmV1, "apply", "-f", "-")
	a := e.next(t)
	if a.Req.Method != http.MethodPost || a.Sim == nil || a.Sim.After == nil || a.Sim.Before != nil {
		t.Fatalf("create ask: %+v", a.Req)
	}
	e.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil || !strings.Contains(r.stdout, "configmap/app-config created") || !strings.Contains(r.stderr, "Warning: kube-belay: your user approved") {
		t.Fatalf("apply create: %s", r)
	}
	w := e.rec.writes(mark)
	if len(w) != 1 || w[0].BodySHA != a.Req.BodySHA256 {
		t.Fatalf("persisted writes %+v, approved body %s", w, a.Req.BodySHA256)
	}

	v2 := strings.Replace(cmV1, `"1OO"`, `"100"`, 1)
	e.srv.SetHold(2 * time.Second)
	mark = e.rec.mark()
	ch = e.kubectlAsync(v2, "apply", "-f", "-")
	a = e.next(t)
	if !strings.Contains(a.Req.ContentType, "strategic-merge-patch") {
		t.Fatalf("content type %q", a.Req.ContentType)
	}
	if len(a.Changes) == 0 || a.Changes[0].Path != "data.max_connections" || a.Changes[0].Old != "1OO" || a.Changes[0].New != "100" {
		t.Fatalf("changes %+v", a.Changes)
	}
	// Nobody answers within the hold: kubectl gets the held message.
	r := wait(t, ch)
	if r.err == nil || !strings.Contains(r.stderr, "Error from server (Forbidden)") || !strings.Contains(r.stderr, "is waiting for your user") {
		t.Fatalf("held: %s", r)
	}
	t.Logf("what kubectl printed for a held request:\n%s", r.stderr)
	first := a.Req.BodySHA256
	e.answer(a, policy.Allow, "") // late yes
	if len(e.rec.writes(mark)) != 0 {
		t.Fatal("written on a late yes without a retry")
	}
	// The retry of the same command goes through without a new prompt.
	r = e.kubectlRun(v2, "apply", "-f", "-")
	if r.err != nil || !strings.Contains(r.stdout, "configmap/app-config configured") {
		t.Fatalf("retry: %s", r)
	}
	w = e.rec.writes(mark)
	if len(w) != 1 || w[0].BodySHA != first {
		t.Fatalf("A4: retry body differs: %+v vs %s", w, first)
	}
	t.Logf("A4: client-side apply retry sent the same PATCH body (sha256 %s…)", first[:12])
	cm, _ := e.adminCS.CoreV1().ConfigMaps("apply").Get(context.Background(), "app-config", metav1.GetOptions{})
	if cm.Data["max_connections"] != "100" {
		t.Fatalf("not applied: %v", cm.Data)
	}
}

// Server-side apply goes through the same hold and dry run.
func TestServerSideApply(t *testing.T) {
	e := need(t)
	e.namespace(t, "ssa")
	doc := strings.Replace(cmV1, "namespace: apply", "namespace: ssa", 1)
	ch := e.kubectlAsync(doc, "apply", "--server-side", "-f", "-")
	a := e.next(t)
	if a.Req.ContentType != "application/apply-patch+yaml" || a.Req.Method != http.MethodPatch {
		t.Fatalf("ssa request %s %s", a.Req.Method, a.Req.ContentType)
	}
	if kobj.Str(a.Sim.After, "data", "mode") != "fast" || a.Sim.Before != nil {
		t.Fatalf("dry run of SSA create: %v", a.Sim.After)
	}
	// Wave 1: it was labelled PATCH above "a new object is created".
	if box := renderAsk(a); !strings.Contains(box, "CREATE (SERVER-SIDE APPLY)  configmap/app-config in ssa") || !strings.Contains(box, "create (server-side apply) configmap/app-config in ssa. Approve?") {
		t.Errorf("SSA create prompt:\n%s", box)
	}
	e.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil || !strings.Contains(r.stdout, "serverside-applied") {
		t.Fatalf("ssa: %s", r)
	}
	// Change it: an SSA patch on an existing object shows the change.
	ch = e.kubectlAsync(strings.Replace(doc, "mode: fast", "mode: safe", 1), "apply", "--server-side", "-f", "-")
	a = e.next(t)
	if a.Req.Action() != "patch" {
		t.Errorf("an SSA patch of an existing object is named %q", a.Req.Action())
	}
	if len(a.Changes) != 1 || a.Changes[0].Path != "data.mode" {
		t.Fatalf("ssa changes %+v", a.Changes)
	}
	e.answer(a, policy.Deny, "")
	r := wait(t, ch)
	if r.err == nil || !strings.Contains(r.stderr, "said no to request") {
		t.Fatalf("ssa reject: %s", r)
	}
	cm, _ := e.adminCS.CoreV1().ConfigMaps("ssa").Get(context.Background(), "app-config", metav1.GetOptions{})
	if cm.Data["mode"] != "fast" {
		t.Fatal("rejected SSA changed the object")
	}
}

const deploy = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: NS, labels: {app: web}}
spec:
  replicas: 3
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: nginx:1.27}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: NS}
spec:
  selector: {app: web}
  ports: [{port: 80}]
`

// ownedPods creates a ReplicaSet owned by the Deployment and pods owned by
// the ReplicaSet, as the controllers would (envtest runs none).
func ownedPods(t *testing.T, e *Env, ns string, n int) {
	t.Helper()
	ctx := context.Background()
	d, err := e.adminCS.AppsV1().Deployments(ns).Get(ctx, "web", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctrl := true
	rsYAML := `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"web-5d4f","namespace":"` + ns + `","labels":{"app":"web"},
"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"web","uid":"` + string(d.UID) + `","controller":true}]},
"spec":{"replicas":3,"selector":{"matchLabels":{"app":"web"}},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"nginx:1.27"}]}}}}`
	e.setup(t, rsYAML, "create", "-f", "-")
	rs, err := e.adminCS.AppsV1().ReplicaSets(ns).Get(ctx, "web-5d4f", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-5d4f-" + string(rune('a'+i)), Labels: map[string]string{"app": "web"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: &ctrl}}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.27"}}}}
		if _, err := e.adminCS.CoreV1().Pods(ns).Create(ctx, p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

// Scale to zero is held with KB114, rejected with a note, and the agent
// reads the note; replicas stay.
func TestScaleToZeroRejected(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "scale")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ch := e.kubectlAsync("", "scale", "deployment/web", "-n", ns, "--replicas=0")
	a := e.next(t)
	if a.Req.Subresource != "scale" {
		t.Fatalf("scale request %+v", a.Req)
	}
	hasFinding(t, a, "KB114", "from 3 to 0", "all its pods stop")
	e.answer(a, policy.Deny, "no: the config is wrong, not the replicas")
	r := wait(t, ch)
	if r.err == nil || !strings.Contains(r.stderr, `Their note: "no: the config is wrong, not the replicas"`) || !strings.Contains(r.stderr, "Nothing has been changed.") {
		t.Fatalf("scale reject: %s", r)
	}
	t.Logf("what kubectl printed for a rejection:\n%s", r.stderr)
	d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
	if *d.Spec.Replicas != 3 {
		t.Fatal("replicas changed")
	}
}

// Rolling restart and image change; allowed by policy, the finding reaches
// kubectl as a Warning (A8).
func TestAllowedWriteShowsFindingsInKubectl(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "warn")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	p, err := policy.Parse([]byte("defaults: {write: allow}\n"), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(p)
	r := e.kubectlRun("", "set", "image", "deployment/web", "-n", ns, "web=nginx:1.28")
	if r.err != nil || !strings.Contains(r.stderr, "Warning: kube-belay: KB116 the pod template changes: rolling restart of 3 pod(s); image web: nginx:1.27 -> nginx:1.28") {
		t.Fatalf("A8: %s", r)
	}
	t.Logf("A8: kubectl printed: %s", strings.TrimSpace(r.stderr))
}

// An immutable selector change is refused by the dry run: nothing is
// forwarded, nobody is asked, kubectl shows the API server's own error and
// kube-belay's KB111 warning.
func TestImmutableSelectorRefusedByDryRun(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "immut")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	mark := e.rec.mark()
	r := e.kubectlRun("", "patch", "deployment/web", "-n", ns, "--type=merge", "-p",
		`{"spec":{"selector":{"matchLabels":{"app":"web2"}},"template":{"metadata":{"labels":{"app":"web2"}}}}}`)
	if r.err == nil || !strings.Contains(r.stderr, "field is immutable") || !strings.Contains(r.stderr, "Warning: kube-belay: KB111 spec.selector of deployment/web") {
		t.Fatalf("immutable: %s", r)
	}
	if e.q.Len() != 0 || len(e.rec.writes(mark)) != 0 {
		t.Fatal("asked or forwarded")
	}
	t.Logf("kubectl printed:\n%s", r.stderr)
}

// Deleting a Deployment: the blast radius follows owner references to the
// ReplicaSet and pods and finds the Service that loses them. A5: kubectl
// sends propagationPolicy in the DELETE body.
func TestDeleteDeploymentBlastRadius(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "cascade")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ownedPods(t, e, ns, 3)
	mark := e.rec.mark()
	ch := e.kubectlAsync("", "delete", "deployment/web", "-n", ns)
	a := e.next(t)
	if a.Blast == nil || a.Blast.Total != 5 || a.Blast.Pods != 3 {
		t.Fatalf("blast %+v", a.Blast)
	}
	hasFinding(t, a, "KB104", "stops 3 pod(s)")
	hasFinding(t, a, "KB105", "Service "+ns+"/web loses all 3 pod(s)")
	e.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil || !strings.Contains(r.stdout, "deleted") {
		t.Fatalf("delete: %s", r)
	}
	w := e.rec.writes(mark)
	if len(w) != 1 || w[0].Method != "DELETE" || !strings.Contains(w[0].Body, `"propagationPolicy":"Background"`) {
		t.Fatalf("A5: %+v", w)
	}
	t.Logf("A5: kubectl delete body: %s", w[0].Body)
}

// A5: `kubectl delete -l` lists, then sends one DELETE per object; each is
// held on its own.
func TestDeleteBySelectorIsOneRequestPerObject(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "bylabel")
	for _, n := range []string{"a", "b", "c"} {
		e.setup(t, "", "create", "configmap", "cm-"+n, "-n", ns)
		e.setup(t, "", "label", "configmap", "cm-"+n, "-n", ns, "tier=cache")
	}
	mark := e.rec.mark()
	ch := e.kubectlAsync("", "delete", "configmaps", "-l", "tier=cache", "-n", ns)
	var names []string
	for i := 0; i < 3; i++ {
		a := e.next(t)
		if a.Req.Verb != "delete" {
			t.Fatalf("verb %s", a.Req.Verb)
		}
		names = append(names, a.Req.Name)
		e.answer(a, policy.Allow, "")
	}
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("delete -l: %s", r)
	}
	if len(e.rec.writes(mark)) != 3 {
		t.Fatalf("writes %+v", e.rec.writes(mark))
	}
	t.Logf("A5: kubectl delete -l sent %d single DELETEs: %v", len(names), names)
}

// A6: a dry-run deletecollection returns the list of items it would delete;
// kube-belay counts them.
func TestDeleteCollectionDryRun(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "coll")
	for _, n := range []string{"a", "b", "c"} {
		e.setup(t, "", "create", "configmap", "x-"+n, "-n", ns)
	}
	res := e.adminCS.CoreV1().RESTClient().Delete().Namespace(ns).Resource("configmaps").Param("dryRun", "All").Do(context.Background())
	raw, err := res.Raw()
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	json.Unmarshal(raw, &list)
	if kobj.Kind(list) != "ConfigMapList" || len(kobj.Slice(list, "items")) != 3 {
		t.Fatalf("A6: dry-run deletecollection answer: kind %s, %d items", kobj.Kind(list), len(kobj.Slice(list, "items")))
	}
	t.Logf("A6: dry-run deletecollection returned a %s with %d items", kobj.Kind(list), len(kobj.Slice(list, "items")))
	done := make(chan error, 1)
	go func() {
		done <- e.agentCS.CoreV1().ConfigMaps(ns).DeleteCollection(context.Background(), metav1.DeleteOptions{}, metav1.ListOptions{})
	}()
	a := e.next(t)
	if a.Req.Verb != "deletecollection" || a.Blast == nil || a.Blast.Total != 3 {
		e.answer(a, policy.Deny, "")
		t.Fatalf("collection ask %+v %+v sim=%+v body=%s\n%s", a.Req.Verb, a.Blast, a.Sim, a.Req.Body, renderAsk(a))
	}
	e.answer(a, policy.Deny, "")
	if err := <-done; err == nil || !strings.Contains(err.Error(), "said no to") {
		t.Fatalf("client-go error: %v", err)
	}
	l, _ := e.adminCS.CoreV1().ConfigMaps(ns).List(context.Background(), metav1.ListOptions{})
	if len(l.Items) != 3 {
		t.Fatal("rejected deletecollection deleted something")
	}
}

// Namespace delete: inventory, PVC data with reclaim Delete, the pod using
// it; a policy rule on KB101 denies it without asking.
func TestNamespaceDeleteWithData(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "shop")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ownedPods(t, e, ns, 2)
	e.setup(t, `apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-shop-data}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Delete
  storageClassName: standard
  hostPath: {path: /tmp/pv-shop}
  claimRef: {namespace: `+ns+`, name: data-postgres-0}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data-postgres-0, namespace: `+ns+`}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: standard
  volumeName: pv-shop-data
  resources: {requests: {storage: 1Gi}}
---
apiVersion: v1
kind: Pod
metadata: {name: postgres-0, namespace: `+ns+`}
spec:
  containers: [{name: pg, image: postgres:17}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: data-postgres-0}}]
---
apiVersion: v1
kind: Secret
metadata: {name: db, namespace: `+ns+`}
stringData: {password: hunter2}
`, "apply", "-f", "-")

	// First the PVC alone: KB102 says the data goes.
	ch := e.kubectlAsync("", "delete", "pvc", "data-postgres-0", "-n", ns, "--wait=false")
	a := e.next(t)
	hasFinding(t, a, "KB102", "volume pv-shop-data", "reclaim policy Delete", "used by pod postgres-0")
	t.Logf("prompt for the PVC delete:\n%s", stripANSI(renderAsk(a)))
	e.answer(a, policy.Deny, "no: the config is wrong, not the data")
	if r := wait(t, ch); r.err == nil {
		t.Fatalf("pvc delete went through: %s", r)
	}

	// Then the whole namespace.
	ch = e.kubectlAsync("", "delete", "namespace", ns, "--wait=false")
	a = e.next(t)
	hasFinding(t, a, "KB101", "deletes namespace shop and everything in it")
	hasFinding(t, a, "KB102", "pv-shop-data")
	hasFinding(t, a, "KB104")
	if a.Findings[0].Severity != "critical" {
		t.Error("critical first")
	}
	e.answer(a, policy.Deny, "")
	wait(t, ch)

	// A rule that denies namespace deletes answers without asking.
	p, err := policy.Parse([]byte("rules:\n  - name: no-namespace-delete\n    when: {findings: [KB101]}\n    action: deny\n    message: Namespaces are deleted by people.\n"), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(p)
	r := e.kubectlRun("", "delete", "namespace", ns, "--wait=false")
	if r.err == nil || !strings.Contains(r.stderr, `request #`) || !strings.Contains(r.stderr, "is not allowed") || !strings.Contains(r.stderr, "Nobody was asked") {
		t.Fatalf("denied: %s", r)
	}
	t.Logf("what kubectl printed for a rule deny:\n%s", r.stderr)
	if e.q.Len() != 0 {
		t.Fatal("asked although denied")
	}
	if _, err := e.adminCS.CoreV1().Namespaces().Get(context.Background(), ns, metav1.GetOptions{}); err != nil {
		t.Fatal(err)
	}
}

// CRD delete counts the custom resources that go with it.
func TestCRDDelete(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "crd")
	e.setup(t, `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.example.com}
spec:
  group: example.com
  scope: Namespaced
  names: {plural: widgets, singular: widget, kind: Widget}
  versions:
    - name: v1
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
`, "apply", "-f", "-")
	time.Sleep(2 * time.Second) // CRD established
	for _, n := range []string{"a", "b"} {
		e.setup(t, "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: "+n+", namespace: "+ns+"}\n", "apply", "-f", "-")
	}
	ch := e.kubectlAsync("", "delete", "crd", "widgets.example.com", "--wait=false")
	a := e.next(t)
	hasFinding(t, a, "KB103", "all 2 Widget objects")
	e.answer(a, policy.Deny, "")
	wait(t, ch)
}

// A Service selector change counts the pods behind it before and after.
func TestServiceSelectorChange(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "svc")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ownedPods(t, e, ns, 3)
	ch := e.kubectlAsync("", "patch", "service/web", "-n", ns, "-p", `{"spec":{"selector":{"app":"webx"}}}`)
	a := e.next(t)
	hasFinding(t, a, "KB113", "selector app=web → app=webx", "pods behind it: 3 → 0", "traffic to it stops")
	e.answer(a, policy.Deny, "")
	wait(t, ch)
}

// A3: every patch type, PUT and POST replayed with dryRun=All returns the
// object as it would be stored, and nothing is persisted when rejected.
func TestDryRunReplayAllWriteKinds(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "replay")
	e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v0")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"merge", []string{"patch", "configmap/c", "-n", ns, "--type=merge", "-p", `{"data":{"k":"v1"}}`}, "v1"},
		{"json", []string{"patch", "configmap/c", "-n", ns, "--type=json", "-p", `[{"op":"replace","path":"/data/k","value":"v2"}]`}, "v2"},
		{"strategic", []string{"patch", "configmap/c", "-n", ns, "--type=strategic", "-p", `{"data":{"k":"v3"}}`}, "v3"},
	}
	for _, c := range cases {
		ch := e.kubectlAsync("", c.args...)
		a := e.next(t)
		if got := kobj.Str(a.Sim.After, "data", "k"); got != c.want {
			t.Errorf("A3 %s: dry run returned k=%q, want %q", c.name, got, c.want)
		}
		e.answer(a, policy.Deny, "")
		wait(t, ch)
	}
	// PUT (kubectl replace) and POST (kubectl create).
	cm, _ := e.adminCS.CoreV1().ConfigMaps(ns).Get(context.Background(), "c", metav1.GetOptions{})
	cm.Data["k"] = "v4"
	cm.ManagedFields = nil
	cm.APIVersion, cm.Kind = "v1", "ConfigMap"
	b, _ := json.Marshal(cm)
	ch := e.kubectlAsync(string(b), "replace", "-f", "-")
	a := e.next(t)
	if a.Req.Method != http.MethodPut || kobj.Str(a.Sim.After, "data", "k") != "v4" {
		t.Errorf("A3 PUT: %s %v", a.Req.Method, a.Sim.After["data"])
	}
	e.answer(a, policy.Deny, "")
	wait(t, ch)
	ch = e.kubectlAsync("", "create", "configmap", "d", "-n", ns, "--from-literal=x=y")
	a = e.next(t)
	if a.Req.Method != http.MethodPost || kobj.Str(a.Sim.After, "data", "x") != "y" || kobj.Str(a.Sim.After, "metadata", "uid") == "" {
		t.Errorf("A3 POST: %v", a.Sim.After)
	}
	e.answer(a, policy.Deny, "")
	wait(t, ch)
	cm, _ = e.adminCS.CoreV1().ConfigMaps(ns).Get(context.Background(), "c", metav1.GetOptions{})
	if cm.Data["k"] != "v0" {
		t.Fatalf("a dry run persisted: %v", cm.Data)
	}
	if _, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(context.Background(), "d", metav1.GetOptions{}); err == nil {
		t.Fatal("rejected create persisted")
	}
}

// A write changed between the late approval and the retry is asked again.
func TestChangedBetweenApprovalAndRetry(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "race")
	e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v0")
	e.srv.SetHold(time.Second)
	args := []string{"patch", "configmap/c", "-n", ns, "--type=merge", "-p", `{"data":{"k":"agent"}}`}
	ch := e.kubectlAsync("", args...)
	a := e.next(t)
	wait(t, ch)
	e.answer(a, policy.Allow, "") // late yes
	// Someone else changes the very field the patch changes: what the
	// person approved (k: v0 → agent) is not what would happen now.
	e.setup(t, "", "patch", "configmap/c", "-n", ns, "--type=merge", "-p", `{"data":{"k":"someone"}}`)
	e.srv.SetHold(20 * time.Second)
	ch = e.kubectlAsync("", args...)
	a2 := e.next(t)
	if !strings.Contains(a2.Repeat, "what it does is not what they saw any more") {
		t.Fatalf("repeat %q", a2.Repeat)
	}
	e.answer(a2, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatal(r)
	}
}

// Secret reads are asked; impersonation and token requests are refused.
func TestSecretsImpersonationTokens(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "sec")
	e.setup(t, "", "create", "secret", "generic", "db", "-n", ns, "--from-literal=password=hunter2")
	ch := e.kubectlAsync("", "get", "secret", "db", "-n", ns, "-o", "jsonpath={.data.password}")
	a := e.next(t)
	if a.Req.Class != "sensitive-read" {
		t.Fatal(a.Req.Class)
	}
	e.answer(a, policy.Deny, "")
	r := wait(t, ch)
	if r.err == nil || strings.Contains(r.stdout, "aHVudGVyMg") || !strings.Contains(r.stderr, "Nothing was returned.") {
		t.Fatalf("secret: %s", r)
	}
	r = e.kubectlRun("", "get", "pods", "-n", ns, "--as=system:admin")
	if r.err == nil || !strings.Contains(r.stderr, "act as another user") {
		t.Fatalf("impersonation: %s", r)
	}
	e.setup(t, "", "create", "serviceaccount", "bot", "-n", ns)
	r = e.kubectlRun("", "create", "token", "bot", "-n", ns)
	if r.err == nil || !strings.Contains(r.stderr, "never lets an agent create tokens") {
		t.Fatalf("token: %s", r)
	}
	if r := e.kubectlRun("", "auth", "can-i", "delete", "pods", "-n", ns); strings.TrimSpace(r.stdout) != "yes" {
		t.Fatalf("auth can-i should pass as a review: %s", r)
	}
}

// exec and port-forward are classified before the upgrade and asked with
// the command; approved, the upgrade request reaches the API server, which
// cannot connect to a kubelet in envtest.
func TestExecAndPortForwardAreAsked(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "conn")
	e.setup(t, "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: "+ns+"}\nspec: {containers: [{name: c, image: busybox}]}\n", "apply", "-f", "-")
	mark := e.upgrades.mark()
	ch := e.kubectlAsync("", "exec", "p", "-n", ns, "--", "rm", "-rf", "/data")
	a := e.next(t)
	if a.Req.Verb != "exec" || strings.Join(a.Req.ExecCommand, " ") != "rm -rf /data" {
		t.Fatalf("exec ask %+v", a.Req)
	}
	e.answer(a, policy.Allow, "")
	r := wait(t, ch)
	t.Logf("exec through kube-belay in envtest (no kubelet): %s", strings.TrimSpace(r.stderr))
	e.upgrades.mu.Lock()
	n := len(e.upgrades.sent) - mark
	e.upgrades.mu.Unlock()
	if n == 0 {
		t.Fatal("the approved exec did not go upstream on the upgrade transport")
	}
	// kubectl only port-forwards to a Running pod; envtest has no kubelet
	// to make it one, so set the status by hand.
	pod, _ := e.adminCS.CoreV1().Pods(ns).Get(context.Background(), "p", metav1.GetOptions{})
	pod.Status.Phase = corev1.PodRunning
	if _, err := e.adminCS.CoreV1().Pods(ns).UpdateStatus(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	ch = e.kubectlAsync("", "port-forward", "pod/p", "-n", ns, "15432:5432")
	a = e.next(t)
	if a.Req.Verb != "portforward" {
		t.Fatalf("port-forward ask %+v", a.Req)
	}
	if !strings.Contains(renderAsk(a), "opens a network tunnel from this machine into pod p") {
		t.Error(renderAsk(a))
	}
	e.answer(a, policy.Deny, "")
	// kubectl opens the tunnel lazily, on the first connection to the local
	// port, so it may still be waiting; stop it.
	select {
	case r = <-ch:
		t.Logf("port-forward after the rejection: %s", strings.TrimSpace(r.stderr))
	case <-time.After(3 * time.Second):
		t.Log("port-forward rejected; kubectl was still listening locally and is stopped by the test timeout")
	}
}

// The log of the whole run verifies.
func TestZZLogChain(t *testing.T) {
	e := need(t)
	n, _, problem, err := auditVerify(e.logDir)
	if err != nil || problem != "" {
		t.Fatalf("chain: %v %s", err, problem)
	}
	t.Logf("audit log: %d lines, chain intact", n)
}
