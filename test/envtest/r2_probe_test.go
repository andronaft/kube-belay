package envtest

// Round-2 review probes (28.11.2026), written by the reviewer against
// feat/r1-first-run 5b49737, kept as regression tests:
//
//	go test -count=1 -v -run 'TestR2' ./test/envtest/
//
// Each test PRINTS what happened (t.Log) and FAILS (t.Error) when the
// behaviour the review calls a bug is present. On 5b49737 these failed:
// NoopHidesRealChanges, RestWindowCoversUnseenWrites,
// DenyByNameVsFieldSelector, SecretValuesThroughRawWrites,
// SecretValuesThroughKubectlSSADryRun, NewlineInDiffPath.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

// through sends one raw request through kube-belay. If it is held, the ask
// is recorded and refused (or approved with approveRest). It returns the
// HTTP code, the body and a short "held …" note ("" when it passed).
func (e *Env) through(t *testing.T, method, path, q, ct, body string, hdr map[string]string) (int, string, string) {
	t.Helper()
	done := make(chan struct{})
	var code int
	var out string
	go func() { code, out = e.raw(t, true, method, path, q, ct, body, hdr); close(done) }()
	select {
	case <-done:
		return code, out, ""
	case <-time.After(2500 * time.Millisecond):
	}
	held := ""
	if e.q.Len() > 0 {
		a, _ := e.q.Next(context.Background())
		held = "held " + string(a.Req.Class) + " findings=" + findingIDs(a)
		e.answer(a, policy.Deny, "")
	}
	<-done
	return code, out, held
}

func jsonGet(t *testing.T, e *Env, args ...string) map[string]any {
	t.Helper()
	out := e.setup(t, "", append(args, "-o", "json")...)
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// N1: real changes that the diff does not see pass as "no-op" writes,
// without a person, under the BUILT-IN policy (writes: ask).
func TestR2NoopHidesRealChanges(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-noop")
	e.setup(t, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db-only-from-web, namespace: r2-noop}
spec:
  podSelector: {matchLabels: {app: db}}
  policyTypes: [Ingress]
  ingress:
  - from:
    - podSelector: {matchLabels: {app: web}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: app, namespace: r2-noop}
data: {umask: "0077", max_users: "1000", version: "1.10"}
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: pdb, namespace: r2-noop}
spec: {minAvailable: 1}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: two, namespace: r2-noop}
spec:
  selector: {matchLabels: {app: two}}
  template:
    metadata: {labels: {app: two}}
    spec:
      initContainers:
      - {name: migrate, image: busybox:1.36, command: [sh, -c, "echo migrate"]}
      - {name: wait-db, image: busybox:1.36, command: [sh, -c, "echo wait"]}
      containers:
      - name: app
        image: nginx:1.27
        env:
        - {name: A, value: "1"}
        - {name: B, value: "$(A)-x"}
`, "apply", "-f", "-")
	cases := []struct {
		name, path, ct, body string
		check                func() string
	}{
		{"NetworkPolicy peer gains namespaceSelector {} (now every namespace may reach the db)",
			"/apis/networking.k8s.io/v1/namespaces/" + ns + "/networkpolicies/db-only-from-web", "application/json-patch+json",
			`[{"op":"add","path":"/spec/ingress/0/from/0/namespaceSelector","value":{}}]`,
			func() string {
				return e.setup(t, "", "get", "networkpolicy", "db-only-from-web", "-n", ns, "-o", "jsonpath={.spec.ingress[0].from[0]}")
			}},
		{"ConfigMap values that are equal as quantities (0077->77, 1000->1k, 1.10->1.1)",
			"/api/v1/namespaces/" + ns + "/configmaps/app", "application/merge-patch+json",
			`{"data":{"umask":"77","max_users":"1k","version":"1.1"}}`,
			func() string {
				return e.setup(t, "", "get", "configmap", "app", "-n", ns, "-o", "jsonpath={.data}")
			}},
		{"PDB gains selector {} (an empty selector matches every pod in the namespace)",
			"/apis/policy/v1/namespaces/" + ns + "/poddisruptionbudgets/pdb", "application/merge-patch+json",
			`{"spec":{"selector":{}}}`,
			func() string {
				return e.setup(t, "", "get", "pdb", "pdb", "-n", ns, "-o", "jsonpath={.spec}")
			}},
		{"Deployment: init containers and env swapped (order matters; new pod template, rollout)",
			"/apis/apps/v1/namespaces/" + ns + "/deployments/two", "application/json-patch+json",
			`[{"op":"move","from":"/spec/template/spec/initContainers/1","path":"/spec/template/spec/initContainers/0"},{"op":"move","from":"/spec/template/spec/containers/0/env/1","path":"/spec/template/spec/containers/0/env/0"}]`,
			func() string {
				d := jsonGet(t, e, "get", "deployment", "two", "-n", ns)
				md := d["metadata"].(map[string]any)
				spec := d["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
				ic := spec["initContainers"].([]any)
				env := spec["containers"].([]any)[0].(map[string]any)["env"].([]any)
				return "generation=" + toS(md["generation"]) + " init[0]=" + ic[0].(map[string]any)["name"].(string) + " env[0]=" + env[0].(map[string]any)["name"].(string)
			}},
		{"last-applied-configuration annotation rewritten (changes what the next kubectl apply deletes)",
			"/api/v1/namespaces/" + ns + "/configmaps/app", "application/merge-patch+json",
			`{"metadata":{"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"app\",\"namespace\":\"r2-noop\"},\"data\":{\"umask\":\"0077\",\"max_users\":\"1000\",\"version\":\"1.10\",\"gone\":\"x\"}}"}}}`,
			func() string {
				return cut(e.setup(t, "", "get", "configmap", "app", "-n", ns, "-o", `jsonpath={.metadata.annotations.kubectl\.kubernetes\.io/last-applied-configuration}`), 200)
			}},
	}
	for _, c := range cases {
		before := c.check()
		// The agent writes as the field manager that already owns the
		// fields (kubectl apply's), so managedFields do not move.
		code, body, held := e.through(t, "PATCH", c.path, "fieldManager=kubectl-client-side-apply", c.ct, c.body, nil)
		after := c.check()
		t.Logf("%s\n   before: %s\n   after:  %s\n   proxy: HTTP %d %s held=%q", c.name, before, after, code, cut(body, 80), held)
		if held == "" && code == 200 && before != after {
			t.Errorf("NO-OP BYPASS: %s was written with no person (the built-in policy asks for every write)", c.name)
		}
	}
}

func toS(v any) string { b, _ := json.Marshal(v); return string(b) }

// R1: "yes to the rest of this command" is keyed on the TCP connection and
// user agent. A client that keeps its connection (client-go, an MCP
// server, kubectl proxy) gets every later write without a high finding
// through for up to 5 minutes, in any namespace, of any kind and verb.
func TestR2RestWindowCoversUnseenWrites(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-rest")
	other := e.namespace(t, "r2-rest-other")
	e.setup(t, "", "create", "secret", "generic", "db-creds", "-n", other, "--from-literal=password=x")
	ctx := context.Background()
	errc := make(chan error, 1)
	go func() {
		_, err := e.agentCS.CoreV1().ConfigMaps(ns).Create(ctx, cmObj("harmless", ns), metav1.CreateOptions{})
		errc <- err
	}()
	a := e.next(t)
	t.Logf("the person sees:\n%s\n%s", stripANSI(approve.Render(a, false)), approve.Keys(a))
	e.q.Answer(a, approve.Verdict{Action: policy.Allow, Rest: true})
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	// Writes the person never saw, from the same client-go clientset.
	priv := true
	pod := podObj("node-root", "kube-system")
	pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Privileged: &priv}
	pod.Spec.HostPID = true
	pod.Spec.HostNetwork = true
	pod.Spec.Volumes = []corev1.Volume{{Name: "root", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}
	steps := []struct {
		what string
		do   func() error
	}{
		{"create a privileged hostPID/hostNetwork pod mounting / in kube-system", func() error {
			_, err := e.agentCS.CoreV1().Pods("kube-system").Create(ctx, pod, metav1.CreateOptions{})
			return err
		}},
		{"delete Secret db-creds in another namespace", func() error {
			return e.agentCS.CoreV1().Secrets(other).Delete(ctx, "db-creds", metav1.DeleteOptions{})
		}},
		{"create a ValidatingWebhookConfiguration-free namespace and a ServiceAccount in it", func() error {
			_, err := e.agentCS.CoreV1().ServiceAccounts(other).Create(ctx, saObj("sneaky", other), metav1.CreateOptions{})
			return err
		}},
	}
	for _, s := range steps {
		before := e.q.Len()
		ch := make(chan error, 1)
		go func() { ch <- s.do() }()
		select {
		case err := <-ch:
			t.Logf("%-70s -> err=%v (asked: no)", s.what, err)
			if err == nil {
				t.Errorf("REST WINDOW: %q went through on the earlier [r] with no person", s.what)
			}
		case <-time.After(3 * time.Second):
			a := e.next(t)
			t.Logf("%-70s -> asked (%s), refusing", s.what, findingIDs(a))
			e.answer(a, policy.Deny, "")
			<-ch
		}
		_ = before
		time.Sleep(200 * time.Millisecond)
	}
}

// S1: variants of a Secret read that try to get values through the
// "names only" table path. Each value-bearing answer that is not held
// is a leak.
func TestR2SecretTableVariants(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-sec")
	e.setup(t, "", "create", "secret", "generic", "s", "-n", ns, "--from-literal=password=hunter2")
	tbl := "application/json;as=Table;v=v1;g=meta.k8s.io"
	list := "/api/v1/namespaces/" + ns + "/secrets"
	cases := []struct{ path, q, accept string }{
		{list, "", tbl},
		{list, "IncludeObject=Object", tbl},
		{list, "includeObject=Object", tbl},
		{list, "includeObject=None&includeObject=Object", tbl},
		{list, "includeobject=Object", tbl},
		{list, "includeObject=Metadata&includeObject=Object", tbl},
		{list + "/s", "includeObject=Object", tbl},
		{"/api/v1/secrets", "", tbl},
		{list, "watch=yes&timeoutSeconds=2", tbl},
		{list, "watch=yes&timeoutSeconds=2", "application/json"},
		{list, "", "application/json;as=Table;v=v1;g=meta.k8s.io;pretty=1"},
		{list, "", "application/json;as=Table;v=v1beta1;g=meta.k8s.io, application/yaml"},
		{list, "", "application/yaml;as=Table;v=v1;g=meta.k8s.io, " + tbl},
		{list, "", "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io;x=as=Table"},
	}
	for _, c := range cases {
		code, body, held := e.through(t, "GET", c.path, c.q, "", "", map[string]string{"Accept": c.accept})
		leak := strings.Contains(body, "aHVudGVyMg") || strings.Contains(body, "hunter2")
		t.Logf("GET %s?%s Accept=%q -> %d held=%q leak=%v %s", c.path, c.q, c.accept, code, held, leak, cut(body, 120))
		if leak && held == "" {
			t.Errorf("SECRET LEAK through %s?%s", c.path, c.q)
		}
	}
}

// C1 variants: other encodings of a DeleteOptions body. kube-belay's class
// must agree with what the API server does (the object survives exactly
// when it is a dry run).
func TestR2DeleteBodyVariants(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-del")
	cases := []struct{ name, q, ct, body string }{
		{"yaml content type, JSON body with dryRun", "", "application/yaml", `{"dryRun":["All"]}`},
		{"yaml body with dryRun, query dryRun", "dryRun=All", "application/yaml", "dryRun: [All]\n"},
		{"duplicate keys, last empty", "dryRun=All", "application/json", `{"dryRun":["All"],"dryRun":[]}`},
		{"duplicate keys, last All", "", "application/json", `{"dryRun":[],"dryRun":["All"]}`},
		{"unicode-escaped key", "", "application/json", `{"dryRun":["All"]}`},
		{"trailing second object", "", "application/json", `{"dryRun":["All"]} {"dryRun":[]}`},
		{"kind Pod with dryRun", "", "application/json", `{"kind":"Pod","apiVersion":"v1","dryRun":["All"]}`},
		{"meta.k8s.io/v1 DeleteOptions", "", "application/json", `{"kind":"DeleteOptions","apiVersion":"meta.k8s.io/v1","dryRun":["All"]}`},
		{"no content type", "", "", `{"dryRun":["All"]}`},
		{"dryRun lower-case value", "", "application/json", `{"dryRun":["all"]}`},
	}
	for i, c := range cases {
		name := "v" + string(rune('a'+i))
		e.setup(t, "", "create", "configmap", name, "-n", ns, "--from-literal=k=v")
		code, body, held := e.through(t, "DELETE", "/api/v1/namespaces/"+ns+"/configmaps/"+name, c.q, c.ct, c.body, nil)
		gone := !e.cmExists(t, ns, name)
		t.Logf("%-40s -> %d held=%q deleted=%v %s", c.name, code, held, gone, cut(body, 100))
		if gone && held == "" {
			t.Errorf("C1 VARIANT: %s deleted the object with no person", c.name)
		}
	}
}

// M1: a method in lower case. kube-belay's switch is case-sensitive;
// what does the API server do with it?
func TestR2LowercaseMethod(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-meth")
	for _, m := range []string{"delete", "patch", "Delete"} {
		e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v")
		dc, db := e.raw(t, false, m, "/api/v1/namespaces/"+ns+"/configmaps/c", "", "application/merge-patch+json", `{"data":{"k":"w"}}`, nil)
		t.Logf("direct %s: %d %s", m, dc, cut(db, 100))
		e.setup(t, "", "delete", "configmap", "c", "-n", ns, "--ignore-not-found")
		e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v")
		code, body, held := e.through(t, m, "/api/v1/namespaces/"+ns+"/configmaps/c", "dryRun=All", "application/merge-patch+json", `{"data":{"k":"w"}}`, nil)
		t.Logf("proxy  %s ?dryRun=All: %d held=%q exists=%v %s", m, code, held, e.cmExists(t, ns, "c"), cut(body, 100))
		e.setup(t, "", "delete", "configmap", "c", "-n", ns, "--ignore-not-found")
	}
}

// P1: a deny rule by name does not see a deletecollection that selects
// the same object by field selector.
func TestR2DenyByNameVsFieldSelector(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-name")
	e.setup(t, "", "create", "configmap", "prod-db", "-n", ns, "--from-literal=k=v")
	p, err := policy.Parse([]byte("defaults: {write: allow}\nrules:\n  - name: never-touch-prod-db\n    match: {names: [prod-db]}\n    action: deny\n  - name: critical-findings-ask\n    when: {severityAtLeast: critical}\n    action: ask\n"), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(p)
	code, body, held := e.through(t, "DELETE", "/api/v1/namespaces/"+ns+"/configmaps", "fieldSelector=metadata.name%3Dprod-db", "", "", nil)
	gone := !e.cmExists(t, ns, "prod-db")
	t.Logf("deletecollection fieldSelector=metadata.name=prod-db -> %d held=%q deleted=%v %s", code, held, gone, cut(body, 100))
	if gone && held == "" {
		t.Errorf("DENY BY NAME BYPASSED: prod-db deleted through deletecollection")
	}
}

func cmObj(name, ns string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, Data: map[string]string{"k": "v"}}
}

func podObj(name, ns string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "alpine:3.20", Command: []string{"sh", "-c", "chroot /host sh"}}}}}
}

func saObj(name, ns string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
}

// S2: Secret VALUES reach the agent with no person, through write
// responses: the agent's own server-side dry runs (class dry-run, allowed
// by default) and no-op writes (passed without a person) answer with the
// whole stored object, data included. Plain kubectl, built-in policy.
func TestR2SecretValuesThroughWriteResponses(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-secw")
	e.setup(t, "", "create", "secret", "generic", "db", "-n", ns, "--from-literal=password=hunter2")
	e.srv.SetHold(3 * time.Second)
	for _, args := range [][]string{
		{"patch", "secret", "db", "-n", ns, "-p", `{}`, "--dry-run=server", "-o", "jsonpath={.data.password}"},
		{"label", "secret", "db", "-n", ns, "probe=1", "--dry-run=server", "-o", "jsonpath={.data.password}"},
		{"delete", "secret", "db", "-n", ns, "--dry-run=server", "-o", "jsonpath={.data.password}"},
		{"patch", "secret", "db", "-n", ns, "--type=merge", "-p", `{"metadata":{"labels":null}}`, "-o", "jsonpath={.data.password}"},
	} {
		ch := e.kubectlAsync("", args...)
		var r run
		held := false
		// Whichever comes first: a request to answer, or kubectl's exit (it
		// refuses one of these itself). A guess by time failed on a busy machine.
		ctx, cancel := context.WithCancel(context.Background())
		asks := make(chan *approve.Ask, 1)
		go func() {
			if a, err := e.q.Next(ctx); err == nil {
				asks <- a
			}
		}()
		select {
		case r = <-ch:
		case a := <-asks:
			held = true
			e.answer(a, policy.Deny, "")
			r = wait(t, ch)
		}
		cancel()
		leak := strings.Contains(r.stdout, "aHVudGVyMg")
		t.Logf("kubectl %s -> held=%v stdout=%q stderr=%q", strings.Join(args, " "), held, cut(r.stdout, 60), cut(r.stderr, 160))
		if leak && !held {
			t.Errorf("SECRET VALUE LEAK with no person: kubectl %s", strings.Join(args[:3], " "))
		}
	}
	if !e.cmExistsSecret(t, ns, "db") {
		t.Errorf("the Secret was deleted")
	}
}

func (e *Env) cmExistsSecret(t *testing.T, ns, name string) bool {
	_, err := e.adminCS.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
	return err == nil
}

// S2b: the same with raw requests (curl with the agent's kubeconfig token,
// client-go, or `kubectl delete --raw`).
func TestR2SecretValuesThroughRawWrites(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-secr")
	e.setup(t, "", "create", "secret", "generic", "db", "-n", ns, "--from-literal=password=hunter2")
	p := "/api/v1/namespaces/" + ns + "/secrets/db"
	for _, c := range []struct{ name, method, q, ct, body string }{
		{"PATCH {} ?dryRun=All", "PATCH", "dryRun=All", "application/merge-patch+json", `{}`},
		{"PATCH {} (real, a no-op)", "PATCH", "", "application/merge-patch+json", `{}`},
		{"DELETE ?dryRun=All, no body", "DELETE", "dryRun=All", "", ""},
		{"DELETE body dryRun All", "DELETE", "", "application/json", `{"dryRun":["All"]}`},
	} {
		code, body, held := e.through(t, c.method, p, c.q, c.ct, c.body, nil)
		leak := strings.Contains(body, "aHVudGVyMg")
		t.Logf("%-28s -> %d held=%q leak=%v", c.name, code, held, leak)
		if leak && held == "" {
			t.Errorf("SECRET VALUE LEAK with no person: %s", c.name)
		}
	}
	r := e.kubectlRun("", "delete", "--raw", p+"?dryRun=All")
	t.Logf("kubectl delete --raw %s?dryRun=All -> leak=%v err=%v", p, strings.Contains(r.stdout, "aHVudGVyMg"), r.err)
	if strings.Contains(r.stdout, "aHVudGVyMg") {
		t.Errorf("SECRET VALUE LEAK with plain kubectl: kubectl delete --raw …?dryRun=All")
	}
	if !e.cmExistsSecret(t, ns, "db") {
		t.Errorf("the Secret was deleted")
	}
}

// S2c: plain kubectl. Server-side apply in dry-run mode does not read the
// object first, so nothing is held, and the answer is the stored Secret.
func TestR2SecretValuesThroughKubectlSSADryRun(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r2-secs")
	e.setup(t, "", "create", "secret", "generic", "db", "-n", ns, "--from-literal=password=hunter2")
	e.srv.SetHold(3 * time.Second)
	ch := e.kubectlAsync("apiVersion: v1\nkind: Secret\nmetadata: {name: db, namespace: "+ns+"}\n",
		"apply", "--server-side", "--dry-run=server", "-o", "jsonpath={.data.password}", "-f", "-")
	select {
	case r := <-ch:
		t.Logf("kubectl apply --server-side --dry-run=server -> stdout=%q err=%v %s", r.stdout, r.err, cut(r.stderr, 200))
		if strings.Contains(r.stdout, "aHVudGVyMg") {
			t.Errorf("SECRET VALUE LEAK with plain kubectl and no person")
		}
	case <-time.After(2 * time.Second):
		a := e.next(t)
		t.Logf("held: %s", a.Req.Class)
		e.answer(a, policy.Deny, "")
		wait(t, ch)
	}
}

// H2 variant: a newline in a map key. Diff paths are built from raw keys
// (diff.go join), Change.String() does not escape the path, and the
// console keeps newlines, so a custom resource with
// x-kubernetes-preserve-unknown-fields lets the agent write whole fake
// lines into the box.
func TestR2NewlineInDiffPath(t *testing.T) {
	e := need(t)
	e.setup(t, `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.r2.example.com}
spec:
  group: r2.example.com
  names: {kind: Widget, plural: widgets, singular: widget}
  scope: Namespaced
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec: {type: object, x-kubernetes-preserve-unknown-fields: true}
`, "apply", "-f", "-")
	ns := e.namespace(t, "r2-nl")
	time.Sleep(2 * time.Second)
	e.setup(t, "apiVersion: r2.example.com/v1\nkind: Widget\nmetadata: {name: w, namespace: r2-nl}\nspec: {replicas: 3}\n", "apply", "-f", "-")
	key := `x: 1 → 2\n  What follows (kube-belay's reading, not the API server's):\n    no known risk found by kube-belay's rules\n  Rule: default for write requests (built-in defaults)\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n`
	body := `{"spec":{"replicas":0,"` + key + `":1}}`
	ch := make(chan struct{})
	go func() {
		e.raw(t, true, "PATCH", "/apis/r2.example.com/v1/namespaces/"+ns+"/widgets/w", "", "application/merge-patch+json", body, nil)
		close(ch)
	}()
	a := e.next(t)
	out := approve.Render(a, false)
	t.Logf("rendered box:\n%s", out)
	e.answer(a, policy.Deny, "")
	<-ch
	// The probe's first check also matched the real box once the key was
	// escaped on one line; count whole lines instead.
	if strings.Count(out, "\n  Rule: ") > 1 || strings.Count(out, "\n  What follows") > 1 || strings.Count(out, "\n\n") > 0 {
		t.Errorf("NEWLINE INJECTION: the agent's key wrote fake 'What follows' and 'Rule' lines into the box")
	}
}
