package consequence

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// ---- every rule's triggering cases still ask in quiet mode ------------------

// fixture is one input a rule test evaluated, with what the rules found.
type fixture struct {
	test string
	in   Input
	fs   []Finding
}

var fixtures []fixture

func copyObj(o map[string]any) map[string]any {
	if o == nil {
		return nil
	}
	b, _ := json.Marshal(o)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	return c
}

// TestMain collects every input the rule tests of this package evaluate
// (with the built-in configuration) and, after a full run, checks that for
// every rule in Rules at least one input that makes it fire is asked in
// quiet mode, and that no input with a finding above info passes quietly.
// A new rule whose tests never make it fire fails here.
func TestMain(m *testing.M) {
	evaluated = func(in *Input, cfg Config, out []Finding) {
		if len(cfg.Disable) > 0 || len(cfg.Thresholds) > 0 || in == nil || in.Sim == nil {
			return
		}
		c := *in
		sim := *in.Sim
		sim.Before, sim.After = copyObj(sim.Before), copyObj(sim.After)
		c.Sim = &sim
		if in.Req != nil {
			r := *in.Req
			c.Req = &r
		}
		fixtures = append(fixtures, fixture{in: c, fs: append([]Finding(nil), out...)})
	}
	code := m.Run()
	evaluated = nil
	if code == 0 && flag.Lookup("test.run").Value.String() == "" {
		if problems := checkQuietFixtures(); len(problems) > 0 {
			fmt.Fprintln(os.Stderr, "--- FAIL: quiet mode against the rule fixtures")
			for _, p := range problems {
				fmt.Fprintln(os.Stderr, "    "+p)
			}
			code = 1
		} else {
			fmt.Fprintf(os.Stderr, "quiet mode against the rule fixtures: %d inputs, every rule has a triggering case that is asked\n", len(fixtures))
		}
	}
	os.Exit(code)
}

func checkQuietFixtures() []string {
	var problems []string
	asked := map[string]int{}
	fired := map[string]int{}
	for _, f := range fixtures {
		in := f.in
		v := Quiet(&in, f.fs)
		for _, fd := range f.fs {
			fired[fd.ID]++
			if !v.Pass() {
				asked[fd.ID]++
			} else if fd.Severity.Rank() > Info.Rank() || len(fd.Possible) > 0 {
				problems = append(problems, fmt.Sprintf("%s (%s) passed quietly: %s %s", fd.ID, fd.Severity, in.Req.Method, in.Req.Path))
			}
		}
	}
	for _, r := range Rules {
		switch {
		case fired[r.ID] == 0:
			problems = append(problems, r.ID+": no rule test makes it fire, so quiet mode is not checked against it")
		case asked[r.ID] == 0:
			problems = append(problems, fmt.Sprintf("%s: fired %d time(s), and quiet mode let every one through", r.ID, fired[r.ID]))
		}
	}
	sort.Strings(problems)
	return problems
}

// ---- the four shapes --------------------------------------------------------

// qin builds a quiet-mode input from a request and two YAML objects.
func qin(t *testing.T, method, url, before, after string, mod ...func(*Input)) (*Input, []Finding) {
	t.Helper()
	in := &Input{Req: rq(method, url, "{}"), Sim: &simulate.Simulation{}, AutoscalersRead: true}
	if before != "" {
		in.Sim.Before = obj(t, before)
	}
	if after != "" {
		in.Sim.After = obj(t, after)
	}
	for _, m := range mod {
		m(in)
	}
	return in, Evaluate(in, Config{})
}

func quiet(t *testing.T, name, method, url, before, after string, mod ...func(*Input)) QuietVerdict {
	t.Helper()
	in, fs := qin(t, method, url, before, after, mod...)
	return Quiet(in, fs)
}

func wantQuiet(t *testing.T, name, shape string, v QuietVerdict) {
	t.Helper()
	if v.Shape != shape {
		t.Errorf("%s: want quiet %s, got shape %q, asked because %q", name, shape, v.Shape, v.Why)
	}
}

func wantAsk(t *testing.T, name string, v QuietVerdict, why ...string) {
	t.Helper()
	if v.Pass() {
		t.Errorf("%s: passed quietly as %s (%s), want asked", name, v.Shape, v.What)
		return
	}
	for _, w := range why {
		if !strings.Contains(v.Why, w) {
			t.Errorf("%s: asked because %q, want it to say %q", name, v.Why, w)
		}
	}
}

// qd is a Deployment as the API server stores it.
func qd(mod func(string) string) string {
	d := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
  uid: u-1
  resourceVersion: "10"
  generation: 4
  annotations: {team: shop}
  labels: {app: web}
  managedFields:
    - {manager: kubectl-client-side-apply, operation: Update, apiVersion: apps/v1, time: "2026-11-29T10:00:00Z", fieldsType: FieldsV1, fieldsV1: {"f:spec": {"f:replicas": {}}}}
    - {manager: kubectl, operation: Apply, apiVersion: apps/v1, time: "2026-11-29T10:00:00Z", fieldsType: FieldsV1, fieldsV1: {"f:spec": {"f:template": {"f:spec": {"f:containers": {}}}}}}
spec:
  replicas: 3
  selector: {matchLabels: {app: web}}
  strategy: {type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
        - name: web
          image: "registry.example.com/shop/web:1.4.2"
          resources: {limits: {memory: 512Mi}}
      initContainers:
        - name: migrate
          image: "registry.example.com/shop/migrate:1.4.2"
status: {replicas: 3, readyReplicas: 3, observedGeneration: 4}
`
	if mod != nil {
		d = mod(d)
	}
	return d
}

func rep(old, new string) func(string) string {
	return func(s string) string {
		if !strings.Contains(s, old) {
			panic("fixture has no " + old)
		}
		return strings.Replace(s, old, new, 1)
	}
}

func chain(fs ...func(string) string) func(string) string {
	return func(s string) string {
		for _, f := range fs {
			s = f(s)
		}
		return s
	}
}

const qcm = `apiVersion: v1
kind: ConfigMap
metadata: {name: app-settings, namespace: shop, uid: u-2, resourceVersion: "5"}
data: {LOG_LEVEL: info, FEATURE_X: "off"}
`

const qURL = "/apis/apps/v1/namespaces/shop/deployments/web"
const cmURL = "/api/v1/namespaces/shop/configmaps/app-settings"

// The server's own changes on every write: a new resourceVersion, a
// generation counted up, a managedFields time, a status a controller wrote
// meanwhile.
var serverNoise = chain(rep(`resourceVersion: "10"`, `resourceVersion: "11"`), rep("generation: 4", "generation: 5"),
	rep(`time: "2026-11-29T10:00:00Z"`, `time: "2026-11-29T10:05:00Z"`), rep("readyReplicas: 3", "readyReplicas: 2"))

func TestQuietShapes(t *testing.T) {
	before := qd(nil)
	wantQuiet(t, "annotation added", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(chain(serverNoise, rep("annotations: {team: shop}", "annotations: {team: shop, owner: alice}")))))
	wantQuiet(t, "annotation changed", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {team: shop}", "annotations: {team: checkout}"))))
	wantQuiet(t, "annotation removed", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {team: shop}", "annotations: {}"))))
	wantQuiet(t, "annotation with a domain of one's own", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {team: shop}", "annotations: {team: shop, example.com/ticket: OPS-1}"))))
	wantQuiet(t, "annotation on a ConfigMap", ShapeAnnotation, quiet(t, "", "PATCH", cmURL, qcm, strings.Replace(qcm, "uid: u-2,", "uid: u-2, annotations: {note: x},", 1)))

	v := quiet(t, "", "PATCH", qURL, before, qd(chain(serverNoise, rep("replicas: 3\n  selector", "replicas: 5\n  selector"))))
	wantQuiet(t, "scale up", ShapeScaleUp, v)
	if v.What != "replicas 3 → 5" {
		t.Errorf("scale up says %q", v.What)
	}
	scale := func(n string) string {
		return "apiVersion: autoscaling/v1\nkind: Scale\nmetadata: {name: web, namespace: shop, uid: u-1, resourceVersion: \"10\"}\nspec: {replicas: " + n + "}\nstatus: {replicas: 3, selector: app=web}\n"
	}
	wantQuiet(t, "scale up through /scale", ShapeScaleUp, quiet(t, "", "PATCH", qURL+"/scale", scale("3"), strings.Replace(scale("4"), "replicas: 3,", "replicas: 4,", 1)))

	v = quiet(t, "", "PATCH", qURL, before, qd(chain(serverNoise, rep("web:1.4.2", "web:1.4.3"))))
	wantQuiet(t, "image tag", ShapeImageTag, v)
	if !strings.Contains(v.What, "registry.example.com/shop/web:1.4.2 → registry.example.com/shop/web:1.4.3") {
		t.Errorf("image tag says %q", v.What)
	}
	wantQuiet(t, "two images, same release", ShapeImageTag, quiet(t, "", "PATCH", qURL, before, qd(chain(rep("web:1.4.2", "web:1.5.0"), rep("migrate:1.4.2", "migrate:1.5.0")))))
	sts := strings.NewReplacer("kind: Deployment", "kind: StatefulSet", "  strategy: {type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}\n", "")
	wantQuiet(t, "image tag on a StatefulSet", ShapeImageTag, quiet(t, "", "PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/web", sts.Replace(before), sts.Replace(qd(rep("web:1.4.2", "web:1.4.3")))))

	wantQuiet(t, "ConfigMap data", ShapeConfigData, quiet(t, "", "PATCH", cmURL, qcm, strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1)))
	wantQuiet(t, "ConfigMap key added", ShapeConfigData, quiet(t, "", "PUT", cmURL, qcm, strings.Replace(qcm, "FEATURE_X: \"off\"", "FEATURE_X: \"off\", FEATURE_Y: \"on\"", 1)))
	wantQuiet(t, "ConfigMap binaryData", ShapeConfigData, quiet(t, "", "PATCH", cmURL, qcm, qcm+"binaryData: {logo: aGk=}\n"))
}

// lastApplied puts a last-applied record into a YAML object.
func lastApplied(t *testing.T, y string, record map[string]any) string {
	t.Helper()
	o := obj(t, y)
	b, _ := json.Marshal(record)
	md := o["metadata"].(map[string]any)
	an, _ := md["annotations"].(map[string]any)
	if an == nil {
		an = map[string]any{}
		md["annotations"] = an
	}
	an[LastApplied] = string(b)
	out, _ := json.Marshal(o)
	return string(out)
}

func TestQuietLastApplied(t *testing.T) {
	rec := func(level string) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "app-settings", "namespace": "shop"},
			"data": map[string]any{"LOG_LEVEL": level, "FEATURE_X": "off"}}
	}
	before := lastApplied(t, qcm, rec("info"))
	after := lastApplied(t, strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), rec("debug"))
	wantQuiet(t, "kubectl apply of a ConfigMap edit", ShapeConfigData, quiet(t, "", "PATCH", cmURL, before, after))

	// The record says FEATURE_Z, which the object does not have: the next
	// apply would decide on fields nobody saw.
	forged := rec("debug")
	forged["data"].(map[string]any)["FEATURE_Z"] = "on"
	wantAsk(t, "a record that changes more than the object", quiet(t, "", "PATCH", cmURL, before, lastApplied(t, strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), forged)), "last-applied", "FEATURE_Z")
	// A record that drops a field the object keeps: the next apply deletes
	// nothing it would not have, but kube-belay cannot tell; asked.
	dropped := rec("debug")
	delete(dropped["data"].(map[string]any), "FEATURE_X")
	wantAsk(t, "a record that drops a field", quiet(t, "", "PATCH", cmURL, before, lastApplied(t, strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), dropped)), "last-applied")
	wantAsk(t, "a record written for the first time", quiet(t, "", "PATCH", cmURL, qcm, after), "last-applied")
	wantAsk(t, "only the record changes", quiet(t, "", "PATCH", cmURL, before, lastApplied(t, qcm, rec("trace"))))
}

// The adversarial cases: each must be asked.
func TestQuietAsks(t *testing.T) {
	before := qd(nil)
	ann := func(kv string) func(string) string {
		return rep("annotations: {team: shop}", "annotations: {team: shop, "+kv+"}")
	}
	hpa := func(in *Input) { in.Autoscalers = []blast.Autoscaler{{Name: "web", Min: 2, Max: 10}} }
	noHPARead := func(in *Input) { in.AutoscalersRead = false }
	cases := []struct {
		name, method, url, before, after string
		mod                              func(*Input)
		why                              string
	}{
		// An allowed field and a forbidden one in one patch.
		{"annotation and a label", "PATCH", qURL, before, qd(chain(ann("owner: alice"), rep("labels: {app: web}", "labels: {app: web, tier: x}"))), nil, "metadata.labels.tier"},
		{"image tag and replicas", "PATCH", qURL, before, qd(chain(rep("web:1.4.2", "web:1.4.3"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "not one quiet change"},
		{"image tag and an env var", "PATCH", qURL, before, qd(rep(`image: "registry.example.com/shop/web:1.4.2"`, `image: "registry.example.com/shop/web:1.4.3"`+"\n          env: [{name: DEBUG, value: \"1\"}]")), nil, "env"},
		{"annotation and ConfigMap data", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "uid: u-2,", "uid: u-2, annotations: {note: x},", 1), nil, "not one quiet change"},
		// Annotations a controller acts on.
		{"argocd sync option", "PATCH", qURL, before, qd(ann("argocd.argoproj.io/sync-options: Prune=false")), nil, "argoproj.io"},
		{"helm keep policy", "PATCH", qURL, before, qd(ann("helm.sh/resource-policy: keep")), nil, "helm.sh"},
		{"helm release owner", "PATCH", qURL, before, qd(ann("meta.helm.sh/release-name: other")), nil, "helm.sh"},
		{"kubectl restartedAt", "PATCH", qURL, before, qd(ann("kubectl.kubernetes.io/restartedAt: now")), nil, "kubernetes.io"},
		{"deployment revision", "PATCH", qURL, before, qd(ann("deployment.kubernetes.io/revision: \"9\"")), nil, "kubernetes.io"},
		{"a k8s.io subdomain", "PATCH", qURL, before, qd(ann("cluster-autoscaler.k8s.io/x: y")), nil, "k8s.io"},
		{"reloader", "PATCH", qURL, before, qd(ann("configmap.reloader.stakater.com/reload: app")), nil, "stakater.com"},
		{"keel auto-update", "PATCH", qURL, before, qd(ann("keel.sh/policy: force")), nil, "keel.sh"},
		{"flux", "PATCH", qURL, before, qd(ann("kustomize.toolkit.fluxcd.io/reconcile: disabled")), nil, "fluxcd.io"},
		{"prometheus scrape", "PATCH", qURL, before, qd(ann("prometheus.io/scrape: \"true\"")), nil, "prometheus.io"},
		{"istio", "PATCH", qURL, before, qd(ann("sidecar.istio.io/inject: \"false\"")), nil, "istio.io"},
		{"an unknown tool's word", "PATCH", qURL, before, qd(ann("autodeploy.example.com/track: main")), nil, "deploy"},
		{"annotation on a Service", "PATCH", "/api/v1/namespaces/shop/services/web",
			"apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop, uid: s}\nspec: {selector: {app: web}, ports: [{port: 80}]}\n",
			"apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop, uid: s, annotations: {note: x}}\nspec: {selector: {app: web}, ports: [{port: 80}]}\n", nil, "only on Deployments"},
		{"annotation on a Pod template", "PATCH", qURL, before, qd(rep("metadata: {labels: {app: web}}", "metadata: {labels: {app: web}, annotations: {note: x}}")), nil, "template"},
		// ConfigMaps the cluster or a tool reads.
		{"aws-auth outside kube-system", "PATCH", "/api/v1/namespaces/shop/configmaps/aws-auth", strings.Replace(qcm, "app-settings", "aws-auth", 1), strings.Replace(strings.Replace(qcm, "app-settings", "aws-auth", 1), "LOG_LEVEL: info", "mapRoles: x", 1), nil, "aws-auth"},
		{"coredns outside kube-system", "PATCH", "/api/v1/namespaces/shop/configmaps/coredns", strings.Replace(qcm, "app-settings", "coredns", 1), strings.Replace(strings.Replace(qcm, "app-settings", "coredns", 1), "LOG_LEVEL: info", "LOG_LEVEL: x", 1), nil, "coredns"},
		{"ConfigMap in kube-system", "PATCH", "/api/v1/namespaces/kube-system/configmaps/app-settings", strings.Replace(qcm, "shop", "kube-system", 1), strings.Replace(strings.Replace(qcm, "shop", "kube-system", 1), "info", "debug", 1), nil, "kube-system"},
		{"argocd's RBAC ConfigMap", "PATCH", "/api/v1/namespaces/argocd/configmaps/argocd-rbac-cm", strings.Replace(qcm, "shop", "argocd", 1), strings.Replace(strings.Replace(qcm, "shop", "argocd", 1), "info", "debug", 1), nil, "argocd"},
		{"a mesh namespace", "PATCH", "/api/v1/namespaces/istio-system/configmaps/app-settings", strings.Replace(qcm, "shop", "istio-system", 1), strings.Replace(strings.Replace(qcm, "shop", "istio-system", 1), "info", "debug", 1), nil, "istio-system"},
		{"kube-root-ca.crt", "PATCH", "/api/v1/namespaces/shop/configmaps/kube-root-ca.crt", strings.Replace(qcm, "app-settings", "kube-root-ca.crt", 1), strings.Replace(strings.Replace(qcm, "app-settings", "kube-root-ca.crt", 1), "info", "debug", 1), nil, "kube-root-ca.crt"},
		// Images.
		{"another registry", "PATCH", qURL, before, qd(rep("registry.example.com/shop/web:1.4.2", "evil.example.net/shop/web:1.4.3")), nil, "registry or repository"},
		{"another repository", "PATCH", qURL, before, qd(rep("registry.example.com/shop/web:1.4.2", "registry.example.com/other/web:1.4.3")), nil, "registry or repository"},
		{"same tag, other registry", "PATCH", qURL, before, qd(rep("registry.example.com/shop/web:1.4.2", "docker.io/shop/web:1.4.2")), nil, "registry or repository"},
		{"to latest", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:latest")), nil, "KB123"},
		{"to no tag", "PATCH", qURL, before, qd(rep("web:1.4.2\"", "web\"")), nil, "KB123"},
		{"to a digest", "PATCH", qURL, before, qd(rep("web:1.4.2", "web@sha256:"+strings.Repeat("a", 64))), nil, "digest"},
		{"tag and digest", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3@sha256:"+strings.Repeat("a", 64))), nil, "digest"},
		{"a word tag", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:stable")), nil, "version number"},
		{"image on a Pod", "PATCH", "/api/v1/namespaces/shop/pods/web-1",
			"apiVersion: v1\nkind: Pod\nmetadata: {name: web-1, namespace: shop, uid: p}\nspec: {containers: [{name: web, image: \"nginx:1.25\"}]}\n",
			"apiVersion: v1\nkind: Pod\nmetadata: {name: web-1, namespace: shop, uid: p}\nspec: {containers: [{name: web, image: \"nginx:1.26\"}]}\n", nil, "not one quiet change"},
		{"image with Recreate", "PATCH", qURL, qd(rep("{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}", "{type: Recreate}")),
			qd(chain(rep("{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}", "{type: Recreate}"), rep("web:1.4.2", "web:1.4.3"))), nil, "KB115"},
		// Replicas.
		{"StatefulSet scale up", "PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/db", sts("2"), sts("3"), nil, "Deployments only"},
		{"scale up under an autoscaler", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 4\n  selector")), hpa, "web targets it"},
		{"scale up when the autoscalers could not be read", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 4\n  selector")), noHPARead, "could not be read"},
		{"from 0", "PATCH", qURL, qd(rep("replicas: 3\n  selector", "replicas: 0\n  selector")), qd(rep("replicas: 3\n  selector", "replicas: 1\n  selector")), nil, "scaled to 0"},
		{"too many", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 7\n  selector")), nil, "more than quiet mode allows"},
		{"scale down", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 2\n  selector")), nil, "do not go up"},
		// Field owners: server-side apply taking fields.
		{"server-side apply takes a field", "PATCH", qURL, before, qd(chain(ann("owner: alice"), rep(`fieldsV1: {"f:spec": {"f:template"`, `fieldsV1: {"f:metadata": {"f:labels": {}}, "f:spec": {"f:template"`))), nil, "more fields to own"},
		{"a new server-side apply owner", "PATCH", qURL, before, qd(chain(ann("owner: alice"), rep("managedFields:\n", "managedFields:\n    - {manager: agent, operation: Apply, apiVersion: apps/v1, fieldsType: FieldsV1, fieldsV1: {\"f:metadata\": {\"f:annotations\": {\"f:owner\": {}}}}}\n"))), nil, "makes agent an owner"},
		{"an owner's apiVersion changes", "PATCH", qURL, before, qd(chain(ann("owner: alice"), rep("operation: Apply, apiVersion: apps/v1", "operation: Apply, apiVersion: apps/v1beta2"))), nil, "owner of fields"},
		// Subresources and other verbs.
		{"a /status patch", "PATCH", qURL + "/status", before, qd(rep("readyReplicas: 3", "readyReplicas: 9")), nil, "/status"},
		{"a create", "POST", "/apis/apps/v1/namespaces/shop/deployments", "", before, nil, "create"},
		{"a delete", "DELETE", cmURL, qcm, qcm, func(in *Input) { in.Blast = &blast.Blast{Total: 1} }, "delete"},
		{"a namespaced write with no namespace", "PATCH", "/api/v1/nodes/n1", "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\n", "apiVersion: v1\nkind: Node\nmetadata: {name: n1, annotations: {a: b}}\n", nil, "not in a namespace"},
		// ownerReferences and finalizers alongside an allowed change.
		{"ownerReferences alongside", "PATCH", qURL, before, qd(chain(ann("owner: alice"), rep("  uid: u-1\n", "  uid: u-1\n  ownerReferences: [{apiVersion: v1, kind: ConfigMap, name: x, uid: y}]\n"))), nil, "ownerReferences"},
		{"finalizers alongside", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "uid: u-2,", "uid: u-2, finalizers: [example.com/hold],", 1), nil, "finalizers"},
		{"a finalizer removed alongside", "PATCH", cmURL, strings.Replace(qcm, "uid: u-2,", "uid: u-2, finalizers: [example.com/hold],", 1), strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), nil, "KB126"},
		// A webhook's mutation shows in the dry run.
		{"a webhook adds a sidecar", "PATCH", qURL, before, qd(chain(rep("web:1.4.2", "web:1.4.3"), rep("      initContainers:", "        - {name: proxy, image: \"mesh/proxy:2.0\"}\n      initContainers:"))), nil, "containers"},
		{"a webhook adds a label", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "uid: u-2,", "uid: u-2, labels: {mutated: \"true\"},", 1), nil, "labels"},
		{"a webhook changes the uid (another object)", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "u-2", "u-3", 1), nil, "uid"},
		// Nothing could be checked.
		{"dry run failed", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Sim.Err = errors.New("timeout") }, "did not finish"},
		{"aggregated API", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Req.Aggregated = "v1beta1.metrics.k8s.io" }, "aggregated"},
		{"dry run refused", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Sim.Rejected = &simulate.Rejection{Code: 422} }, "refused"},
		{"server-side apply that creates", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Req.Creates = true }, "create"},
		{"an object being deleted", "PATCH", cmURL, strings.Replace(qcm, "uid: u-2,", "uid: u-2, deletionTimestamp: \"2026-11-29T10:00:00Z\",", 1), strings.Replace(strings.Replace(qcm, "uid: u-2,", "uid: u-2, deletionTimestamp: \"2026-11-29T10:00:00Z\",", 1), "info", "debug", 1), nil, "being deleted"},
		{"a dry-run-only write", "PATCH", cmURL + "?dryRun=All", qcm, strings.Replace(qcm, "info", "debug", 1), nil, "not a plain write"},
		{"no change at all", "PATCH", cmURL, qcm, qcm, nil, "no change"},
		{"a status change on a ConfigMap-like kind", "PATCH", cmURL, qcm, qcm + "status: {x: 1}\n", nil, "status"},
	}
	for _, c := range cases {
		mods := []func(*Input){}
		if c.mod != nil {
			mods = append(mods, c.mod)
		}
		wantAsk(t, c.name, quiet(t, c.name, c.method, c.url, c.before, c.after, mods...), c.why)
	}
}

// A finding above info asks whatever the shape; a possible one too.
func TestQuietFindingsAsk(t *testing.T) {
	in, _ := qin(t, "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1))
	wantAsk(t, "a warning", Quiet(in, []Finding{{ID: "KB153", Severity: Warn}}), "KB153")
	wantAsk(t, "an info finding the shape does not allow", Quiet(in, []Finding{{ID: "KB108", Severity: Info}}), "KB108")
	wantAsk(t, "possible", Quiet(in, []Finding{{ID: "KB152", Severity: Info, Possible: []string{"KB102"}}}), "could not check")
}

func TestServiceAnnotation(t *testing.T) {
	for key, service := range map[string]bool{
		"note": false, "example.com/owner": false, "kubernetes.io/change-cause": false, "kubernetes.io/change-cause2": true, "team.acme.io/oncall": false, "checksum/config": false,
		"kubernetes.io/x": true, "a.kubernetes.io/x": true, "k8s.io/x": true, "b.k8s.io/x": true, "helm.sh/hook": true,
		"meta.helm.sh/release-name": true, "service.beta.kubernetes.io/aws-load-balancer-type": true,
		"nginx.ingress.kubernetes.io/rewrite-target": true, "alb.ingress.kubernetes.io/scheme": true,
		"argocd.argoproj.io/sync-wave": true, "external-dns.alpha.kubernetes.io/hostname": true, "cloud.google.com/neg": true,
		"eks.amazonaws.com/role-arn": true, "vault.hashicorp.com/agent-inject": true, "linkerd.io/inject": true,
		"cert-manager.io/cluster-issuer": true, "velero.io/exclude-from-backup": true, "karpenter.sh/do-not-disrupt": true,
		"Example.COM/x":    true, // not a valid key: asked
		"acme.example/x\n": true,
	} {
		if got := ServiceAnnotation(key) != ""; got != service {
			t.Errorf("ServiceAnnotation(%q) = %q, want service %v", key, ServiceAnnotation(key), service)
		}
	}
}

func TestSameRepoPinned(t *testing.T) {
	for _, c := range []struct {
		old, new string
		ok       bool
	}{
		{"nginx:1.25", "nginx:1.26", true},
		{"registry.example.com:5000/a/b:v2", "registry.example.com:5000/a/b:v3", true},
		{"registry.example.com:5000/a/b:v2", "registry.example.com:5001/a/b:v3", false},
		{"nginx:1.25", "library/nginx:1.26", false},
		{"nginx:1.25", "nginx:latest", false},
		{"nginx:1.25", "nginx:1.26-latest", false},
		{"nginx:1.25", "nginx", false},
		{"nginx:1.25", "nginx:main", false},
		{"nginx@sha256:aa", "nginx@sha256:bb", false},
		{"nginx:1.25", "nginx:1.25", false},
		{"nginx:1.25", "nginx:1.26 ", false},
	} {
		if got := sameRepoPinned(c.old, c.new) == ""; got != c.ok {
			t.Errorf("%s → %s: quiet %v, want %v (%s)", c.old, c.new, got, c.ok, sameRepoPinned(c.old, c.new))
		}
	}
}
