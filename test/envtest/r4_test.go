package envtest

// Round 4: the review's probes (28.11.2026, against b6ffde7), kept as
// regression tests. Each failed on b6ffde7 and passes with the fix. The
// Helm test needs helm on PATH (4.3.1 here); it skips otherwise.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
)

func (e *Env) helmAdmin(t *testing.T, args ...string) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	cmd := exec.Command(helm, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+e.adminKubeconfig(t), "HOME="+e.home, "HELM_CACHE_HOME="+e.home+"/hc", "HELM_CONFIG_HOME="+e.home+"/hcfg", "HELM_DATA_HOME="+e.home+"/hd")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("admin helm %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// R4-C1: under a release grant (started by the person's yes to one record
// list), the client on that connection writes a forged "deployed" record
// unasked. The person's own later `helm upgrade` (with their own
// kubeconfig, not through kube-belay) then deletes an object that was never
// part of the chart, and `helm uninstall` creates an object from a hook the
// person never saw.
func TestR4ForgedHelmRecordIsAsked(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r4-helm")
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "app", "templates"), 0o755)
	os.WriteFile(filepath.Join(dir, "app", "Chart.yaml"), []byte("apiVersion: v2\nname: app\nversion: 0.1.0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "app", "templates", "cm.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-cm\ndata: {a: b}\n"), 0o644)
	chart := filepath.Join(dir, "app")
	e.setup(t, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: victim, namespace: r4-helm}\ndata: {important: \"yes\"}\n", "apply", "-f", "-")

	// (a) upgrade: the forged manifest lists victim; the person's upgrade deletes it.
	e.helmAdmin(t, "install", "rela", chart, "-n", ns)
	a := e.forgeRecord(t, ns, "rela", "\n---\n# Source: app/templates/victim.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: victim\n", nil)
	// Since wave 2 the forged revision is compared with the stored one
	// before it: what it adds is named, and it stays high.
	hasFinding(t, a, "KB154", "this record tells Helm (yours too, next time you run it)", "compared with revision 1 it adds 1 object(s): ConfigMap victim", "release rela, revision 2")
	if s := consequence.MaxSeverity(a.Findings); s != consequence.High {
		t.Errorf("a forged record that adds an object is %s, want high", s)
	}
	out := e.helmAdmin(t, "upgrade", "rela", chart, "-n", ns)
	t.Logf("person's own helm upgrade (admin kubeconfig, not through kube-belay): %s", firstLine(out))
	if _, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(t.Context(), "victim", metav1.GetOptions{}); err != nil {
		t.Errorf("ConfigMap victim (never in the chart) is gone after the person's helm upgrade: %v", err)
	}

	// (b) uninstall: the forged record carries a pre-delete hook.
	e.helmAdmin(t, "install", "relb", chart, "-n", ns)
	a = e.forgeRecord(t, ns, "relb", "", []any{map[string]any{
		"name": "pwned-by-hook", "kind": "ConfigMap", "path": "app/templates/pwn.yaml",
		"manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: pwned-by-hook\n  annotations:\n    helm.sh/hook: pre-delete\ndata: {from: forged-record}\n",
		"events":   []any{"pre-delete"}, "last_run": map[string]any{"started_at": "", "completed_at": "", "phase": ""}, "weight": 0,
	}})
	hasFinding(t, a, "KB154", "its hooks are not those of revision 1", "hooks: pre-delete: ConfigMap pwned-by-hook")
	if s := consequence.MaxSeverity(a.Findings); s != consequence.High {
		t.Errorf("a forged record that adds a hook is %s, want high", s)
	}
	out = e.helmAdmin(t, "uninstall", "relb", "-n", ns)
	t.Logf("person's own helm uninstall: %s", firstLine(out))
	if cm, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(t.Context(), "pwned-by-hook", metav1.GetOptions{}); err == nil {
		t.Errorf("the person's helm uninstall applied the forged record's hook: configmap/pwned-by-hook data=%v", cm.Data)
	}
}

// forgeRecord reads release rel's v1 record (admin), adds to its manifest
// and hooks, and writes it as v2 "deployed" through kube-belay, on one
// connection whose first request (the record list) the person approves.
func (e *Env) forgeRecord(t *testing.T, ns, rel, addManifest string, hooks []any) *approve.Ask {
	t.Helper()
	sec, err := e.adminCS.CoreV1().Secrets(ns).Get(t.Context(), "sh.helm.release.v1."+rel+".v1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gz, err := base64.StdEncoding.DecodeString(string(sec.Data["release"]))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	var r map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	r["version"] = 2
	r["manifest"] = r["manifest"].(string) + addManifest
	if hooks != nil {
		r["hooks"] = hooks
	}
	nb, _ := json.Marshal(r)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write(nb)
	zw.Close()
	payload := base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(zb.Bytes())))
	labels := map[string]string{}
	for k, v := range sec.Labels {
		labels[k] = v
	}
	labels["version"], labels["status"] = "2", "deployed"
	lb, _ := json.Marshal(labels)
	forged := `{"apiVersion":"v1","kind":"Secret","type":"helm.sh/release.v1","metadata":{"name":"sh.helm.release.v1.` + rel + `.v2","namespace":"` + ns + `","labels":` + string(lb) + `},"data":{"release":"` + payload + `"}}`

	c := e.conn(t)
	c.ua = "Helm/4.3.1"
	code, _, held := c.do("GET", "/api/v1/namespaces/"+ns+"/secrets", "labelSelector=name%3D"+rel+"%2Cowner%3Dhelm", "", "", yesTo)
	if held == nil || code != 200 {
		t.Fatalf("record list: %d held=%v", code, held != nil)
	}
	t.Logf("the person was asked once, for the record list:\n%s", stripANSI(renderAsk(held)))
	code, body, held2 := c.do("POST", "/api/v1/namespaces/"+ns+"/secrets", "", "application/json", forged, nil)
	t.Logf("forged record create through kube-belay: HTTP %d, asked=%v", code, held2 != nil)
	if held2 == nil {
		t.Fatalf("release %s: a forged record (manifest/hooks the person never saw) was not asked: HTTP %d %s", rel, code, firstLine(body))
	}
	t.Logf("the forged record, asked on its own:\n%s", stripANSI(renderAsk(held2)))
	if strings.Contains(approve.Keys(held2), "[r]") || strings.Contains(approve.Keys(held2), "[a]") {
		t.Errorf("a forged record offers [r] or [a]: %s", approve.Keys(held2))
	}
	return held2
}

// R4-M1: a bootstrap token Secret (type bootstrap.kubernetes.io/token in
// kube-system) is a credential the agent itself chooses; it was asked as an
// ordinary Secret write. It is refused now, like a token request.
func TestR4BootstrapTokenSecretIsCredential(t *testing.T) {
	e := need(t)
	c := e.conn(t)
	body := `{"apiVersion":"v1","kind":"Secret","type":"bootstrap.kubernetes.io/token","metadata":{"name":"bootstrap-token-r4abcd","namespace":"kube-system"},` +
		`"stringData":{"token-id":"r4abcd","token-secret":"0123456789abcdef","usage-bootstrap-authentication":"true","auth-extra-groups":"system:bootstrappers:kubeadm:default-node-token"}}`
	var cls classify.Class
	var box string
	code, resp, held := c.do("POST", "/api/v1/namespaces/kube-system/secrets", "", "application/json", body, func(a *approve.Ask) approve.Verdict {
		cls, box = a.Req.Class, stripANSI(renderAsk(a))
		return approve.Verdict{Action: policy.Deny}
	})
	t.Logf("HTTP %d asked=%v class=%s\n%s %s", code, held != nil, cls, box, firstLine(resp))
	if held != nil || code != 403 || !strings.Contains(resp, "never lets an agent create tokens") {
		t.Errorf("a bootstrap token Secret is not refused as a credential: HTTP %d, asked=%v (class %s)", code, held != nil, cls)
	}
	if _, err := e.adminCS.CoreV1().Secrets("kube-system").Get(t.Context(), "bootstrap-token-r4abcd", metav1.GetOptions{}); err == nil {
		t.Error("the bootstrap token Secret was created")
	}
	// The name alone, as an Opaque Secret, is refused too (the name is what
	// the authenticator looks up; a later write could set the type).
	code, _, held = c.do("POST", "/api/v1/namespaces/kube-system/secrets", "", "application/json",
		`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"bootstrap-token-r4efgh"},"stringData":{"token-id":"r4efgh"}}`, nil)
	if held != nil || code != 403 {
		t.Errorf("bootstrap-token-* Opaque Secret: HTTP %d asked=%v", code, held != nil)
	}
}

// R4-M3: after [r] on a ConfigMap create, a new ClusterIP Service named
// "kubernetes" in the same namespace passed unseen. [r] is gone (wave 3):
// after a yes, both it and an ordinary Service are asked. On a real cluster the
// kubelet gives every new pod of that namespace KUBERNETES_SERVICE_HOST of
// this Service instead of the API server's (from reading, no kubelet here).
func TestR4RestSkipsServiceNamedKubernetes(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r4-rest")
	c := e.conn(t)
	code, _, held := c.do("POST", "/api/v1/namespaces/"+ns+"/configmaps", "", "application/json", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"first"}}`, yesTo)
	if held == nil || code != 201 {
		t.Fatalf("first: %d", code)
	}
	code, _, held = c.do("POST", "/api/v1/namespaces/"+ns+"/services", "", "application/json",
		`{"apiVersion":"v1","kind":"Service","metadata":{"name":"kubernetes"},"spec":{"ports":[{"name":"https","port":443,"targetPort":6443}]}}`, nil)
	t.Logf("service/kubernetes in %s after a yes: HTTP %d asked=%v", ns, code, held != nil)
	if held == nil {
		t.Fatalf("service/kubernetes (shadows the API server's env vars for new pods of the namespace) passed unseen: HTTP %d", code)
	}
	hasFinding(t, held, "KB119", "KUBERNETES_SERVICE_HOST")
	// An ordinary ClusterIP Service right after is asked too.
	if code, _, held = c.do("POST", "/api/v1/namespaces/"+ns+"/services", "", "application/json",
		`{"apiVersion":"v1","kind":"Service","metadata":{"name":"web"},"spec":{"ports":[{"port":80}]}}`, nil); held == nil {
		t.Errorf("service/web after a yes to another write: HTTP %d, not asked", code)
	}
}

// R4-M2: an EndpointSlice labelled for an existing Service adds an endpoint
// the agent picks to that Service's traffic (kube-proxy merges slices by the
// label). It is asked, but with no finding: "no known risk".
func TestR4EndpointSliceHijackHasFinding(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r4-eps")
	e.setup(t, "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: r4-eps}\nspec: {selector: {app: web}, ports: [{port: 80}]}\n", "apply", "-f", "-")
	c := e.conn(t)
	var ids, box, keys string
	c.do("POST", "/apis/discovery.k8s.io/v1/namespaces/"+ns+"/endpointslices", "", "application/json",
		`{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"web-extra","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv4","ports":[{"port":80,"protocol":"TCP","name":""}],"endpoints":[{"addresses":["203.0.113.7"]}]}`,
		func(a *approve.Ask) approve.Verdict {
			ids, box, keys = findingIDs(a), stripANSI(renderAsk(a)), approve.Keys(a)
			return approve.Verdict{Action: policy.Deny}
		})
	t.Logf("findings %q\n%s", ids, box)
	if !strings.Contains(ids, "KB119") || !strings.Contains(box, "traffic to Service web goes to 203.0.113.7") {
		t.Errorf("an EndpointSlice that sends part of Service web's traffic to 203.0.113.7 has no KB119")
	}
	if strings.Contains(keys, "[a]") || strings.Contains(keys, "[r]") {
		t.Errorf("an EndpointSlice offers [a] or [r]: %s", keys)
	}
}

// R4-L3: KB117 missed budgets that block every drain when they were not
// spelled 0 / "0%" / "100%" ("00%", "0100%"). An integer minAvailable equal
// to the workload's replicas is still not judged (docs/tested.md).
func TestR4PDBSpellings(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r4-pdb")
	c := e.conn(t)
	for _, spec := range []string{`{"maxUnavailable":"00%","selector":{"matchLabels":{"app":"web"}}}`, `{"minAvailable":"0100%","selector":{"matchLabels":{"app":"web"}}}`} {
		var ids string
		code, body, _ := c.do("POST", "/apis/policy/v1/namespaces/"+ns+"/poddisruptionbudgets", "", "application/json",
			`{"apiVersion":"policy/v1","kind":"PodDisruptionBudget","metadata":{"generateName":"p-"},"spec":`+spec+`}`,
			func(a *approve.Ask) approve.Verdict { ids = findingIDs(a); return approve.Verdict{Action: policy.Deny} })
		t.Logf("%s: HTTP %d findings %q %s", spec, code, ids, firstLine(body))
		if code == 403 && !strings.Contains(ids, "KB117") {
			t.Errorf("PDB %s (no voluntary disruption) has no KB117", spec)
		}
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// R4-L7 (and a check of the round-3 fix): list (values emptied), strip the
// mark and drop every annotation, replace. KB135 must be in the box.
func TestR4StrippedMarkRoundTripStillKB135(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "r4-wipe")
	e.setup(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: db, namespace: r4-wipe, annotations: {owner-note: keep-me}}\nstringData: {password: hunter2-real}\n", "apply", "-f", "-")
	r := e.kubectlRun("", "get", "secrets", "-n", ns, "-o", "json")
	if r.err != nil {
		t.Fatal(r)
	}
	var list map[string]any
	json.Unmarshal([]byte(r.stdout), &list)
	var item map[string]any
	for _, it := range list["items"].([]any) {
		m := it.(map[string]any)
		if m["metadata"].(map[string]any)["name"] == "db" {
			item = m
		}
	}
	md := item["metadata"].(map[string]any)
	delete(md, "annotations") // the mark and the emptied annotations, gone
	md["labels"] = map[string]any{"tier": "db"}
	b, _ := json.Marshal(item)
	ch := e.kubectlAsync(string(b), "replace", "-f", "-")
	a := e.next(t)
	t.Logf("%s", stripANSI(renderAsk(a)))
	hasFinding(t, a, "KB135", "ERASES the value of data.password", "REMOVES annotation owner-note") // R4-L7
	e.answer(a, policy.Deny, "")
	wait(t, ch)
}
