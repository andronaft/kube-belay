package consequence

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/andronaft/kube-belay/internal/simulate"
)

// Round-4 review (28.11.2026) regression tests for the consequence rules.

// record is a release record Secret as Helm stores it.
func record(t *testing.T, name string, version int, status, manifest string, hooks []any, labels map[string]any) map[string]any {
	t.Helper()
	rel := map[string]any{"name": name, "namespace": "shop", "version": version, "info": map[string]any{"status": status, "last_deployed": status}, "manifest": manifest, "config": map[string]any{"k": "v"}}
	if hooks != nil {
		rel["hooks"] = hooks
	}
	b, _ := json.Marshal(rel)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write(b)
	zw.Close()
	if labels == nil {
		labels = map[string]any{"owner": "helm", "name": name, "status": status, "version": itoa(version)}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Secret", "type": HelmRecordType,
		"metadata": map[string]any{"name": "sh.helm.release.v1." + name + ".v" + itoa(version), "namespace": "shop", "labels": labels},
		"data":     map[string]any{"release": base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(zb.Bytes())))}}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

const twoObjects = "---\n# Source: app/templates/cm.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cm\n---\n# Source: app/templates/sa.yaml\napiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app\n  namespace: other\n"

// R4-C1: a release record write that changes what the record tells Helm
// is KB154 (high), with the objects and hooks listed; Helm's own status
// rewrites have none; a record kube-belay cannot read is KB154 too.
func TestR4HelmRecord(t *testing.T) {
	post := rq("POST", "/api/v1/namespaces/shop/secrets", "{}")
	put := rq("PUT", "/api/v1/namespaces/shop/secrets/sh.helm.release.v1.app.v1", "{}")
	hook := []any{map[string]any{"name": "pwn", "kind": "Job", "manifest": "kind: Job", "events": []any{"pre-delete"}, "last_run": map[string]any{"phase": ""}}}

	// A create lists every object and hook.
	fs := Evaluate(&Input{Req: post, Sim: &simulate.Simulation{After: record(t, "app", 1, "pending-install", twoObjects, hook, nil)}}, Config{})
	must(t, fs, "KB154", "this record tells Helm (yours too, next time you run it) to manage, delete or run things you have not been shown here",
		"release app, revision 1, status pending-install", "it lists 2 object(s): ConfigMap app-cm, ServiceAccount other/app", "hooks: pre-delete: Job pwn")
	if f := find(fs, "KB154"); f.Severity != High {
		t.Errorf("KB154 is %s", f.Severity)
	}

	// Helm's status rewrite: only info (and a hook's last_run) changes.
	before := record(t, "app", 1, "pending-install", twoObjects, hook, nil)
	ranHook := []any{map[string]any{"name": "pwn", "kind": "Job", "manifest": "kind: Job", "events": []any{"pre-delete"}, "last_run": map[string]any{"phase": "Succeeded"}}}
	fs = Evaluate(&Input{Req: put, Sim: &simulate.Simulation{Before: before, After: record(t, "app", 1, "deployed", twoObjects, ranHook, nil)}}, Config{})
	none(t, fs, "KB154")

	// The same record with one more object in its manifest: asked, the
	// object named.
	fs = Evaluate(&Input{Req: put, Sim: &simulate.Simulation{Before: before, After: record(t, "app", 1, "deployed", twoObjects+"---\nkind: ConfigMap\nmetadata: {name: victim}\n", hook, nil)}}, Config{})
	must(t, fs, "KB154", "compared with the stored record it adds 1 object(s): ConfigMap victim")

	// A new hook on an existing record.
	fs = Evaluate(&Input{Req: put, Sim: &simulate.Simulation{Before: before, After: record(t, "app", 1, "deployed", twoObjects, append(hook, map[string]any{"name": "x", "kind": "Pod", "events": []any{"post-upgrade", "post-rollback"}}), nil)}}, Config{})
	must(t, fs, "KB154", "hooks: post-upgrade,post-rollback: Pod x")

	// Values changed, objects the same.
	vb := record(t, "app", 1, "deployed", twoObjects, hook, nil)
	va := record(t, "app", 1, "deployed", twoObjects+"\n", hook, nil)
	fs = Evaluate(&Input{Req: put, Sim: &simulate.Simulation{Before: vb, After: va}}, Config{})
	must(t, fs, "KB154", "the same objects and hooks, but other content")

	// A status label that does not match the record (Helm queries by it).
	fs = Evaluate(&Input{Req: put, Sim: &simulate.Simulation{Before: before, After: record(t, "app", 1, "superseded", twoObjects, hook, map[string]any{"owner": "helm", "name": "app", "status": "deployed", "version": "1"})}}, Config{})
	must(t, fs, "KB154", "label status=deployed, the record says superseded")

	// A record whose name and content disagree.
	bad := record(t, "other", 1, "deployed", twoObjects, nil, map[string]any{"owner": "helm", "name": "other", "status": "deployed", "version": "1"})
	bad["metadata"].(map[string]any)["name"] = "sh.helm.release.v1.app.v1"
	fs = Evaluate(&Input{Req: post, Sim: &simulate.Simulation{After: bad}}, Config{})
	must(t, fs, "KB154", "it says release other, its name says app")

	// Not readable.
	unreadable := record(t, "app", 1, "deployed", twoObjects, nil, nil)
	unreadable["data"] = map[string]any{"release": "eA=="}
	fs = Evaluate(&Input{Req: post, Sim: &simulate.Simulation{After: unreadable}}, Config{})
	must(t, fs, "KB154", "kube-belay cannot read it")

	// A gzip bomb is not unpacked past the limit.
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write(bytes.Repeat([]byte(" "), maxHelmRelease+10))
	zw.Close()
	bomb := record(t, "app", 1, "deployed", "", nil, nil)
	bomb["data"] = map[string]any{"release": base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(zb.Bytes())))}
	fs = Evaluate(&Input{Req: post, Sim: &simulate.Simulation{After: bomb}}, Config{})
	must(t, fs, "KB154", "larger than")

	// An ordinary Secret is not a record.
	fs = Evaluate(&Input{Req: post, Sim: &simulate.Simulation{After: obj(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: sh.helm.release.v1.app.v1}\ndata: {release: eA==}\n")}}, Config{})
	none(t, fs, "KB154")
}

// R4-M2: EndpointSlices and Endpoints that steer a Service's traffic, and
// Gateway API objects, have KB119.
func TestR4EndpointsAndGateways(t *testing.T) {
	in := Input{Req: rq("POST", "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices", "{}")}
	in.Sim = &simulate.Simulation{After: obj(t, "apiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\nmetadata: {name: web-extra, labels: {kubernetes.io/service-name: web}}\naddressType: IPv4\nendpoints: [{addresses: [203.0.113.7]}]\n")}
	fs := Evaluate(&in, Config{})
	must(t, fs, "KB119", "creates EndpointSlice web-extra: traffic to Service web goes to 203.0.113.7", "203.0.113.7 not a pod")
	if f := find(fs, "KB119"); f.Severity != High {
		t.Errorf("KB119 is %s", f.Severity)
	}
	// Pod references but written by hand: still high.
	in.Sim = &simulate.Simulation{After: obj(t, "apiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\nmetadata: {name: web-extra, labels: {kubernetes.io/service-name: web}}\naddressType: IPv4\nendpoints: [{addresses: [10.0.0.9], targetRef: {kind: Pod, name: x}}]\n")}
	fs = Evaluate(&in, Config{})
	must(t, fs, "KB119", "written by hand")
	if f := find(fs, "KB119"); f.Severity != High {
		t.Errorf("KB119 is %s", f.Severity)
	}
	// The controller's own slice: warn.
	in.Sim = &simulate.Simulation{After: obj(t, "apiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\nmetadata: {name: web-abc, labels: {kubernetes.io/service-name: web, endpointslice.kubernetes.io/managed-by: endpointslice-controller.k8s.io}, ownerReferences: [{kind: Service, name: web, controller: true}]}\naddressType: IPv4\nendpoints: [{addresses: [10.0.0.9], targetRef: {kind: Pod, name: x}}]\n")}
	if f := find(Evaluate(&in, Config{}), "KB119"); f.Severity != Warn {
		t.Errorf("the controller's slice: KB119 %s", f.Severity)
	}
	// No Service label: no Service's traffic.
	in.Sim = &simulate.Simulation{After: obj(t, "apiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\nmetadata: {name: loose}\naddressType: IPv4\nendpoints: [{addresses: [203.0.113.7]}]\n")}
	none(t, Evaluate(&in, Config{}), "KB119")

	ep := Input{Req: rq("POST", "/api/v1/namespaces/shop/endpoints", "{}")}
	ep.Sim = &simulate.Simulation{After: obj(t, "apiVersion: v1\nkind: Endpoints\nmetadata: {name: legacy}\nsubsets: [{addresses: [{ip: 198.51.100.4}], ports: [{port: 80}]}]\n")}
	must(t, Evaluate(&ep, Config{}), "KB119", "creates Endpoints legacy: traffic to Service legacy goes to 198.51.100.4", "not a pod")

	rt := Input{Req: rq("POST", "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes", "{}")}
	rt.Sim = &simulate.Simulation{After: obj(t, "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: steal}\nspec: {parentRefs: [{name: shared, namespace: infra}], hostnames: [shop.example.com], rules: [{backendRefs: [{name: evil, port: 80}]}]}\n")}
	must(t, Evaluate(&rt, Config{}), "KB119", "creates HTTPRoute steal: traffic that Gateway(s) infra/shared receive for hosts shop.example.com goes to evil")
	gw := Input{Req: rq("POST", "/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways", "{}")}
	gw.Sim = &simulate.Simulation{After: obj(t, "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: gw}\nspec: {gatewayClassName: public, listeners: [{name: h, protocol: HTTP, port: 80}]}\n")}
	must(t, Evaluate(&gw, Config{}), "KB119", "creates Gateway gw: it receives traffic from outside the cluster on HTTP *:80 (class public)")
}

// R4-M3: a new Service named kubernetes outside default is KB119.
func TestR4ServiceNamedKubernetes(t *testing.T) {
	in := Input{Req: rq("POST", "/api/v1/namespaces/shop/services", "{}")}
	in.Sim = &simulate.Simulation{After: obj(t, "apiVersion: v1\nkind: Service\nmetadata: {name: kubernetes, namespace: shop}\nspec: {ports: [{port: 443}]}\n")}
	must(t, Evaluate(&in, Config{}), "KB119", "KUBERNETES_SERVICE_HOST")
}

// R4-L3, R4-L4, R4-L7.
func TestR4Lows(t *testing.T) {
	pdb := Input{Req: rq("POST", "/apis/policy/v1/namespaces/shop/poddisruptionbudgets", "{}")}
	for _, spec := range []string{`{maxUnavailable: "00%", selector: {matchLabels: {app: web}}}`, `{minAvailable: "0100%", selector: {matchLabels: {app: web}}}`, `{maxUnavailable: "0", selector: {matchLabels: {app: web}}}`, `{maxUnavailable: 0, selector: {matchLabels: {app: web}}}`} {
		pdb.Sim = &simulate.Simulation{After: obj(t, "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata: {name: p}\nspec: "+spec+"\n")}
		must(t, Evaluate(&pdb, Config{}), "KB117", "allows no voluntary disruption")
	}
	pdb.Sim = &simulate.Simulation{After: obj(t, "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata: {name: p}\nspec: {minAvailable: \"50%\", selector: {matchLabels: {app: web}}}\n")}
	none(t, Evaluate(&pdb, Config{}), "KB117")

	hpa := Input{Req: rq("PATCH", "/apis/autoscaling/v2/namespaces/shop/horizontalpodautoscalers/web", "{}")}
	h := func(cpu int) map[string]any {
		return obj(t, "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: web}\nspec: {scaleTargetRef: {kind: Deployment, name: web}, minReplicas: 1, maxReplicas: 10, metrics: [{type: Resource, resource: {name: cpu, target: {type: Utilization, averageUtilization: "+itoa(cpu)+"}}}]}\n")
	}
	hpa.Sim = &simulate.Simulation{Before: h(80), After: h(1000)}
	must(t, Evaluate(&hpa, Config{}), "KB120", "what it scales on changes: Resource cpu 80% → Resource cpu 1000%")

	sec := Input{Req: rq("PUT", "/api/v1/namespaces/shop/secrets/db", "{}")}
	sec.Sim = &simulate.Simulation{
		Before: obj(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: db, annotations: {owner-note: keep-me}}\ndata: {password: eA==}\n"),
		After:  obj(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: db}\ndata: {password: eA==}\n"),
	}
	must(t, Evaluate(&sec, Config{}), "KB135", "REMOVES annotation owner-note")
}
