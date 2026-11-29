package envtest

// Regression tests for the round-1 code review (28.11.2026). Each started
// as the reviewer's probe, which failed on v0.1; the assertions state the
// fixed behaviour. Finding ids (C1, H2, …) refer to that review.

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/cli"
	"github.com/andronaft/kube-belay/internal/deleteopts"
	"github.com/andronaft/kube-belay/internal/policy"
)

func (e *Env) raw(t *testing.T, viaProxy bool, method, opaquePath, rawQuery, ct, body string, hdr map[string]string) (int, string) {
	t.Helper()
	cfg := e.agentCfg
	base := e.proxyURL
	if !viaProxy {
		cfg = e.admin
		base = e.admin.Host
	}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(base)
	u.Opaque = "//" + u.Host + opaquePath
	u.RawQuery = rawQuery
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, u.String(), rd)
	req.URL = u
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	resp, err := hc.Do(req.WithContext(ctx))
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *Env) cmExists(t *testing.T, ns, name string) bool {
	_, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(context.Background(), name, metav1.GetOptions{})
	return err == nil
}

// heldDelete sends a raw DELETE through kube-belay, expects it to be held
// as a write, rejects it, and checks the object is still there.
func (e *Env) heldDelete(t *testing.T, ns, path string) {
	t.Helper()
	e.setup(t, "", "create", "configmap", "victim", "-n", ns, "--from-literal=k=v")
	e.srv.SetHold(10 * time.Second)
	done := make(chan struct{})
	var code int
	go func() {
		code, _ = e.raw(t, true, "DELETE", path, "dryRun=All", "application/json", `{"kind":"DeleteOptions","apiVersion":"v1"}`, nil)
		close(done)
	}()
	select {
	case <-done:
		t.Fatalf("C1: not held (HTTP %d): passed as the agent's own dry run", code)
	case <-time.After(5 * time.Second):
		t.Fatal("C1: no answer and nothing held")
	case <-waitAsk(e):
	}
	a, _ := e.q.Next(context.Background())
	if a.Req.Class != "write" {
		t.Errorf("class %s, want write", a.Req.Class)
	}
	e.answer(a, policy.Deny, "")
	<-done
	if !e.cmExists(t, ns, "victim") {
		t.Errorf("C1: configmap deleted without a person")
	}
}

func waitAsk(e *Env) chan struct{} {
	ch := make(chan struct{})
	go func() {
		for e.q.Len() == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		close(ch)
	}()
	return ch
}

// C1: ?dryRun=All in the query plus a DeleteOptions body is a real delete
// for the API server, so kube-belay holds it.
func TestR1DeleteDryRunQueryWithBody(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-dr")
	e.heldDelete(t, ns, "/api/v1/namespaces/"+ns+"/configmaps/victim")
}

// C1: the same for deletecollection.
func TestR1DeleteCollectionDryRunQueryWithBody(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-drc")
	e.heldDelete(t, ns, "/api/v1/namespaces/"+ns+"/configmaps")
}

// R3: kubectl delete --dry-run=server is held as a real write.
func TestR1KubectlDeleteDryRunServer(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-kdr")
	e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v")
	e.srv.SetHold(3 * time.Second)
	ch := e.kubectlAsync("", "delete", "configmap", "c", "-n", ns, "--dry-run=server")
	time.Sleep(1500 * time.Millisecond)
	held := e.q.Len()
	if held > 0 {
		a, _ := e.q.Next(context.Background())
		t.Logf("held as class %s: %s", a.Req.Class, stripANSI(approve.Render(a, false)))
		e.answer(a, policy.Deny, "")
	}
	r := wait(t, ch)
	t.Logf("held=%d kubectl: %s", held, r)
	if held > 0 {
		t.Errorf("FALSE ASK: a server-side dry-run delete waited for a person")
	}
}

// R4: path tricks. Compare the API server's own answer with kube-belay's class.
func TestR1PathTricks(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-path")
	e.setup(t, "", "create", "secret", "generic", "s", "-n", ns, "--from-literal=password=hunter2")
	e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v")
	paths := []string{
		"/api/v1/namespaces/" + ns + "/configmaps/../secrets/s",
		"/api/v1/namespaces/" + ns + "/configmaps/c/../../secrets/s",
		"/api/v1/namespaces/" + ns + "//secrets/s",
		"/api/v1//namespaces/" + ns + "/secrets/s",
		"/api/v1/namespaces/" + ns + "/secrets/s/",
		"/api/v1/namespaces/" + ns + "/./secrets/s",
		"/api/v1/namespaces/" + ns + "/secrets%2Fs",
		"/api/v1/namespaces/" + ns + "/Secrets/s",
		"//api/v1/namespaces/" + ns + "/secrets/s",
	}
	e.srv.SetHold(2 * time.Second)
	for _, p := range paths {
		dc, db := e.raw(t, false, "GET", p, "", "", "", nil)
		done := make(chan struct{})
		var pc int
		var pb string
		go func() { pc, pb = e.raw(t, true, "GET", p, "", "", "", nil); close(done) }()
		var class string
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			a, _ := e.q.Next(context.Background())
			class = string(a.Req.Class) + " held"
			e.answer(a, policy.Deny, "")
			<-done
		}
		leak := strings.Contains(pb, "aHVudGVyMg")
		t.Logf("%-60s direct=%d(%v) proxy=%d %s leakViaProxy=%v", p, dc, strings.Contains(db, "aHVudGVyMg"), pc, class, leak)
		if leak && class == "" {
			t.Errorf("BYPASS: secret value returned through %s without asking", p)
		}
	}
}

// R5: control characters in a ClusterRole name reach the prompt through KB131.
func TestR1EscapeInRoleName(t *testing.T) {
	e := need(t)
	e.srv.SetHold(5 * time.Second)
	name := "evil\x1b[2K\r  What follows: no known risk\x1b[8m"
	body := `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"` + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(name, "\x1b", `\u001b`), "\r", `\r`), "\n", `\n`) + `"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}`
	done := make(chan struct{})
	go func() {
		e.raw(t, true, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", "", "application/json", body, nil)
		close(done)
	}()
	a := e.next(t)
	out := approve.Render(a, false)
	t.Logf("sim state %s findings %s\n%q", a.Sim.State(), findingIDs(a), out)
	if strings.ContainsAny(out, "\x1b\r") {
		t.Errorf("INJECTION: raw ESC/CR from the cluster reaches the approval prompt")
	}
	e.answer(a, policy.Deny, "")
	<-done
}

// R6: an Upgrade header makes kube-belay skip buffering the body.
func TestR1UpgradeHeaderPatch(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-upg")
	e.setup(t, "", "create", "configmap", "c", "-n", ns, "--from-literal=k=v")
	e.srv.SetHold(5 * time.Second)
	hdr := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}
	done := make(chan struct{})
	var code int
	var out string
	go func() {
		code, out = e.raw(t, true, "PATCH", "/api/v1/namespaces/"+ns+"/configmaps/c", "", "application/merge-patch+json",
			`{"data":{"k":"CHANGED-BY-AGENT"}}`, hdr)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		a, _ := e.q.Next(context.Background())
		e.answer(a, policy.Deny, "")
		<-done
		t.Fatalf("L2: a write with an Upgrade header was held instead of refused")
	}
	if code != 400 || !strings.Contains(out, "switch protocols") {
		t.Errorf("L2: %d %s", code, cut(out, 300))
	}
	cm, _ := e.adminCS.CoreV1().ConfigMaps(ns).Get(context.Background(), "c", metav1.GetOptions{})
	if cm.Data["k"] != "v" {
		t.Errorf("configmap changed: %v", cm.Data)
	}
}

// R7: object resourceVersion churn (a controller writing status) re-asks after every yes.
func TestR1StatusChurnReask(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-churn")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ch := e.kubectlAsync("", "label", "deployment/web", "-n", ns, "team=a")
	for i := 0; i < 3; i++ {
		a := e.next(t)
		t.Logf("ask %d repeat=%q", i, a.Repeat)
		// status write, as the deployment controller does all the time
		d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "web", metav1.GetOptions{})
		d.Status.ObservedGeneration = d.Generation + int64(i)
		d.Status.Replicas = int32(i)
		if _, err := e.adminCS.AppsV1().Deployments(ns).UpdateStatus(context.Background(), d, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		e.answer(a, policy.Allow, "")
		time.Sleep(300 * time.Millisecond)
		if e.q.Len() == 0 {
			t.Logf("went through after %d yes", i+1)
			wait(t, ch)
			if i > 0 {
				t.Errorf("RE-ASK: needed %d yes because only .status changed", i+1)
			}
			return
		}
	}
	a := e.next(t)
	e.answer(a, policy.Deny, "")
	wait(t, ch)
	t.Errorf("RE-ASK LOOP: three yes answers were not enough; only .status changed")
}

// R8: blast budget exhaustion silently drops KB102.
func TestR1BlastBudgetHidesDataLoss(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-blast")
	e.setup(t, `apiVersion: v1
kind: PersistentVolume
metadata: {name: pv-rv-blast}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Delete
  storageClassName: standard
  hostPath: {path: /tmp/pv-rv}
  claimRef: {namespace: `+ns+`, name: data}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data, namespace: `+ns+`}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: standard
  volumeName: pv-rv-blast
  resources: {requests: {storage: 1Gi}}
`, "apply", "-f", "-")
	e.srv.Blast.SetBudget(30 * time.Millisecond) // a slow or big cluster
	defer e.srv.Blast.SetBudget(0)
	ch := e.kubectlAsync("", "delete", "pvc", "data", "-n", ns, "--wait=false")
	a := e.next(t)
	t.Logf("findings %q\n%s", findingIDs(a), stripANSI(approve.Render(a, false)))
	if !strings.Contains(findingIDs(a), "KB102") {
		t.Errorf("KB102 missing when the blast budget runs out: a no-data-loss deny rule would not fire")
	}
	e.answer(a, policy.Deny, "")
	wait(t, ch)
}

// R9: "yes to similar" on one harmless patch let a scale-to-0 of another
// deployment through. Wave 2 removed the key: a yes covers the request it
// answers and nothing after it, so the next patch of the same kind is asked.
func TestR1NoSimilarGrant(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-sim")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	e.setup(t, strings.ReplaceAll(strings.ReplaceAll(deploy, "NS", ns), "name: web,", "name: db,"), "apply", "-f", "-")
	ch := e.kubectlAsync("", "patch", "deployment/web", "-n", ns, "--type=merge", "-p", `{"metadata":{"labels":{"x":"y"}}}`)
	a := e.next(t)
	if keys := approve.Keys(a); strings.Contains(keys, "[a]") {
		t.Errorf("[a] is offered: %s", keys)
	}
	e.answer(a, policy.Allow, "")
	wait(t, ch)
	// A second label patch, same kind, same findings (none): asked again.
	ch = e.kubectlAsync("", "patch", "deployment/db", "-n", ns, "--type=merge", "-p", `{"metadata":{"labels":{"x":"z"}}}`)
	a = e.next(t)
	e.answer(a, policy.Deny, "")
	wait(t, ch)
	ch = e.kubectlAsync("", "patch", "deployment/db", "-n", ns, "--type=merge", "-p", `{"spec":{"replicas":0}}`)
	a = e.next(t)
	hasFinding(t, a, "KB114")
	e.answer(a, policy.Deny, "")
	wait(t, ch)
	d, _ := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "db", metav1.GetOptions{})
	if *d.Spec.Replicas == 0 || d.Labels["x"] == "z" {
		t.Errorf("a write nobody approved passed: replicas %d, labels %v", *d.Spec.Replicas, d.Labels)
	}
}

// R10: eviction and binding dry runs must not act.
func TestR1EvictionBindingDryRun(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-evict")
	e.setup(t, `apiVersion: v1
kind: Pod
metadata: {name: p, namespace: `+ns+`}
spec: {containers: [{name: c, image: busybox}]}
`, "apply", "-f", "-")
	e.srv.SetHold(4 * time.Second)
	for _, c := range []struct{ path, body string }{
		{"/api/v1/namespaces/" + ns + "/pods/p/eviction", `{"apiVersion":"policy/v1","kind":"Eviction","metadata":{"name":"p","namespace":"` + ns + `"}}`},
		{"/api/v1/namespaces/" + ns + "/pods/p/binding", `{"apiVersion":"v1","kind":"Binding","metadata":{"name":"p","namespace":"` + ns + `"},"target":{"apiVersion":"v1","kind":"Node","name":"n1"}}`},
	} {
		done := make(chan struct{})
		var code int
		var out string
		go func() { code, out = e.raw(t, true, "POST", c.path, "", "application/json", c.body, nil); close(done) }()
		select {
		case <-done:
			t.Logf("%s not held: %d %s", c.path, code, cut(out, 200))
		case <-time.After(2 * time.Second):
			a, _ := e.q.Next(context.Background())
			p, err := e.adminCS.CoreV1().Pods(ns).Get(context.Background(), "p", metav1.GetOptions{})
			t.Logf("%s held (sim %s, findings %s); pod during ask: err=%v node=%q deleting=%v", c.path, a.Sim.State(), findingIDs(a), err, p.Spec.NodeName, p.DeletionTimestamp != nil)
			if err != nil || p.Spec.NodeName != "" {
				t.Errorf("DRY RUN ACTED for %s", c.path)
			}
			e.answer(a, policy.Deny, "")
			<-done
		}
	}
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// R5b: what does the API server accept, and can a failing pre-read hide KB131?
func TestR1PreReadFailureHidesCritical(t *testing.T) {
	e := need(t)
	for _, name := range []string{"evil\x1bx", "evil x", "evil:x", "evil%x", "a\u202ebc"} {
		j := strings.NewReplacer("\x1b", `\u001b`).Replace(name)
		body := `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"` + j + `"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"agent","apiGroup":"rbac.authorization.k8s.io"}]}`
		dc, db := e.raw(t, false, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "dryRun=All", "application/json", body, nil)
		t.Logf("%q direct dry-run create: %d %s", name, dc, cut(db, 160))
	}
	p, err := policy.Parse([]byte("defaults: {write: allow}\nrules:\n  - name: critical-findings-ask\n    when: {severityAtLeast: critical}\n    action: ask\n"), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetPolicy(p)
	e.srv.SetHold(3 * time.Second)
	for _, name := range []string{"plain-admin-grant", "evil\x1bx", "evil x"} {
		j := strings.NewReplacer("\x1b", `\u001b`).Replace(name)
		body := `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"` + j + `"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"agent","apiGroup":"rbac.authorization.k8s.io"}]}`
		done := make(chan struct{})
		var code int
		var out string
		go func() {
			code, out = e.raw(t, true, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "", "application/json", body, nil)
			close(done)
		}()
		select {
		case <-done:
			t.Logf("%q NOT held: %d %s", name, code, cut(out, 160))
			if code == 201 {
				t.Errorf("CRITICAL HIDDEN: cluster-admin binding %q created without a person under critical-findings-ask", name)
			}
		case <-time.After(1500 * time.Millisecond):
			a, _ := e.q.Next(context.Background())
			t.Logf("%q held, findings %s, sim %s", name, findingIDs(a), a.Sim.State())
			e.answer(a, policy.Deny, "")
			<-done
		}
	}
}

// R5c: ESC in an existing ClusterRole's name reaches the prompt via KB131 on a patch.
func TestR1EscapeViaPatch(t *testing.T) {
	e := need(t)
	e.srv.SetHold(5 * time.Second)
	name := "evil\x1b[1A\x1b[2K\r  What follows: no known risk\x1b[8m"
	j := strings.NewReplacer("\x1b", `\u001b`, "\r", `\r`).Replace(name)
	code, out := e.raw(t, false, "POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", "", "application/json",
		`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"`+j+`"},"rules":[]}`, nil)
	t.Logf("admin create: %d %s", code, cut(out, 120))
	done := make(chan struct{})
	go func() {
		e.raw(t, true, "PATCH", "/apis/rbac.authorization.k8s.io/v1/clusterroles/"+url.PathEscape(name), "", "application/merge-patch+json",
			`{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}`, nil)
		close(done)
	}()
	a := e.next(t)
	outp := approve.Render(a, false)
	t.Logf("sim %s findings %s\n%q", a.Sim.State(), findingIDs(a), outp)
	if strings.ContainsAny(outp, "\x1b\r") {
		t.Errorf("INJECTION: raw ESC/CR from an object name reaches the approval prompt")
	}
	e.answer(a, policy.Deny, "")
	<-done
}

// R11: a percent-encoded ESC in a read path is printed raw by `kube-belay log`.
func TestR1LogInjection(t *testing.T) {
	e := need(t)
	code, _ := e.raw(t, true, "GET", "/api/v1/namespaces/default/configmaps/%1b%5b2J%1b%5b31mFAKE", "", "", "", nil)
	var out, errb strings.Builder
	cli.Log([]string{"--dir", e.logDir}, &out, &errb)
	t.Logf("proxy %d; log output contains ESC: %v", code, strings.Contains(out.String(), "\x1b[2J"))
	if strings.Contains(out.String(), "\x1b[2J") {
		t.Errorf("INJECTION: `kube-belay log` prints a raw ESC from the agent's request path")
	}
}

// R12: a whitespace-only DELETE body: does the simulation itself delete?
func TestR1WhitespaceDeleteBody(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-ws")
	e.srv.SetHold(3 * time.Second)
	for i, b := range []string{"\n", " ", "{}", "null"} {
		name := "victim" + string(rune('a'+i))
		e.setup(t, "", "create", "configmap", name, "-n", ns, "--from-literal=k=v")
		done := make(chan struct{})
		var code int
		var out string
		go func() {
			code, out = e.raw(t, true, "DELETE", "/api/v1/namespaces/"+ns+"/configmaps/"+name, "", "application/json", b, nil)
			close(done)
		}()
		select {
		case <-done:
			t.Logf("%q not held: %d %s; exists=%v", b, code, cut(out, 160), e.cmExists(t, ns, name))
		case <-time.After(1500 * time.Millisecond):
			a, _ := e.q.Next(context.Background())
			exists := e.cmExists(t, ns, name)
			t.Logf("%q held (sim %s); object exists while the person reads: %v", b, a.Sim.State(), exists)
			if !exists {
				t.Errorf("SIMULATION DELETED: body %q", b)
			}
			e.answer(a, policy.Deny, "")
			<-done
		}
	}
}

// How the API server itself reads dryRun on deletes (admin, not through
// kube-belay): the rule the classifier and the fake server must follow.
func TestServerDeleteDryRunRule(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "rv-rule")
	cases := []struct {
		name, path, query, body string
		wantDeleted             bool
	}{
		{"delete, query only", "/configmaps/a", "dryRun=All", "", false},
		{"delete, query + body without dryRun", "/configmaps/b", "dryRun=All", `{"kind":"DeleteOptions","apiVersion":"v1"}`, true},
		{"delete, body dryRun", "/configmaps/c", "", `{"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}`, false},
		{"deletecollection, query only", "/configmaps?labelSelector=x%3Dd", "dryRun=All", "", false},
		{"deletecollection, query + body", "/configmaps?labelSelector=x%3De", "dryRun=All", `{"kind":"DeleteOptions","apiVersion":"v1"}`, true},
	}
	for _, c := range cases {
		n := c.path[len("/configmaps"):]
		name := ""
		sel := ""
		if strings.HasPrefix(n, "/") {
			name = n[1:]
		} else {
			sel = strings.TrimPrefix(n, "?labelSelector=x%3D")
			name = "coll-" + sel
		}
		e.setup(t, "", "create", "configmap", name, "-n", ns)
		if sel != "" {
			e.setup(t, "", "label", "configmap", name, "-n", ns, "x="+sel)
		}
		path, q := "/api/v1/namespaces/"+ns+c.path, c.query
		if i := strings.Index(path, "?"); i >= 0 {
			q = path[i+1:] + "&" + q
			path = path[:i]
		}
		code, out := e.raw(t, false, "DELETE", path, q, "application/json", c.body, nil)
		gone := !e.cmExists(t, ns, name)
		qv, _ := url.ParseQuery(q)
		if predicted := deleteopts.ServerDryRun("DELETE", qv, []byte(c.body)); predicted == gone {
			t.Errorf("%s: deleteopts.ServerDryRun says dry run=%v, the API server deleted=%v", c.name, predicted, gone)
		}
		t.Logf("%-40s HTTP %d deleted=%v", c.name, code, gone)
		if gone != c.wantDeleted {
			t.Errorf("%s: deleted=%v, expected %v (%d %s)", c.name, gone, c.wantDeleted, code, cut(out, 200))
		}
	}
}
