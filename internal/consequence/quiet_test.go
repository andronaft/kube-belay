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
	"github.com/andronaft/kube-belay/internal/kobj"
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
// (with the built-in configuration) and, after a full run, checks what
// quiet mode makes of each, with the most permissive body (a merge patch,
// an update that carries its resourceVersion) and the autoscalers read:
//
//   - no input with a finding above info, or one kube-belay could not
//     check, passes quietly;
//   - every rule in Rules fires in at least one input, and at least one of
//     those is asked (a new rule without a test fails here);
//   - for the rules in findingGated, at least one input is a recognised
//     change that only the finding makes ask (without the findings it
//     would pass). For the other rules no recognised change can carry the
//     finding: a verb, kind, path or shape check asks first, so this test
//     does not prove that their finding is what asks.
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
		gated, problems := checkQuietFixtures()
		if len(problems) > 0 {
			fmt.Fprintln(os.Stderr, "--- FAIL: quiet mode against the rule fixtures")
			for _, p := range problems {
				fmt.Fprintln(os.Stderr, "    "+p)
			}
			code = 1
		} else {
			fmt.Fprintf(os.Stderr, "quiet mode against the rule fixtures: %d inputs; every rule fires and is asked; asked only because of the finding: %s\n", len(fixtures), strings.Join(gated, " "))
		}
	}
	os.Exit(code)
}

// autoBody is a patch body that sends exactly what changes from
// in.Sim.Before to in.Sim.After.
func autoBody(in *Input) (string, []byte) {
	if in.Sim.Before == nil || in.Sim.After == nil {
		return "application/merge-patch+json", []byte("{}")
	}
	gr := in.Req.GroupResource()
	var paths []qpath
	qdiff(quietCopy(in.Sim.Before, gr, in.Req.Subresource), quietCopy(in.Sim.After, gr, in.Req.Subresource), nil, &paths)
	body := map[string]any{}
	strategic := false
	for _, p := range paths {
		v, ok := qget(in.Sim.After, p)
		if !ok {
			v = nil
		}
		cur := body
		for i := 0; i < len(p)-1; i++ {
			k := p[i]
			if (k == "containers" || k == "initContainers") && i+1 < len(p)-1 && isIndex(p[i+1]) {
				strategic = true
				c, _ := qget(in.Sim.After, p[:i+2])
				l, _ := cur[k].([]any)
				entry := map[string]any{"name": kobj.Str(c, "name")}
				for _, e := range l {
					if kobj.Str(e, "name") == entry["name"] {
						entry = e.(map[string]any)
					}
				}
				if len(l) == 0 || entry != nil && len(entry) == 1 {
					cur[k] = append(l, entry)
				}
				cur = entry
				i++
				continue
			}
			next, _ := cur[k].(map[string]any)
			if next == nil {
				next = map[string]any{}
				cur[k] = next
			}
			cur = next
		}
		cur[p[len(p)-1]] = v
	}
	b, _ := json.Marshal(body)
	if strategic {
		return "application/strategic-merge-patch+json", b
	}
	return "application/merge-patch+json", b
}

// findingGated are the rules with a test input that is a recognised quiet
// change but for the finding.
var findingGated = []string{"KB153"}

// permissive gives a fixture the body and facts under which quiet mode
// would let it through if its diff were recognised.
func permissive(in *Input) {
	if in.Req == nil || in.Sim == nil {
		return
	}
	for _, o := range []map[string]any{in.Sim.Before, in.Sim.After} {
		if md := kobj.Map(o, "metadata"); md != nil {
			md["resourceVersion"] = "1"
		}
	}
	in.Sim.BeforeRV = "1"
	if in.Req.Verb == "patch" {
		in.Req.ContentType, in.Req.Body = autoBody(in)
	}
	in.AnnotationDomains = []string{"example.com"}
	in.QuietNamespaces = []string{"shop", "prod", "default", "n"}
	in.ReplicaSetsRead = true
	in.AutoscalersRead = true
	if in.ScaleTarget == nil && in.Req.Subresource == "" {
		in.ScaleTarget = in.Sim.Before
	}
}

func checkQuietFixtures() (gated, problems []string) {
	asked := map[string]int{}
	fired := map[string]int{}
	byFinding := map[string]bool{}
	for _, f := range fixtures {
		in := f.in
		permissive(&in)
		v := Quiet(&in, f.fs)
		bare := Quiet(&in, nil)
		for _, fd := range f.fs {
			fired[fd.ID]++
			if !v.Pass() {
				asked[fd.ID]++
				if bare.Pass() && (fd.Severity.Rank() > Info.Rank() || len(fd.Possible) > 0) {
					byFinding[fd.ID] = true
				}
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
	for _, id := range findingGated {
		if !byFinding[id] {
			problems = append(problems, id+": no input is a recognised change that only this finding makes ask")
		}
	}
	for id := range byFinding {
		gated = append(gated, id)
	}
	sort.Strings(gated)
	sort.Strings(problems)
	return gated, problems
}

// ---- the three shapes -------------------------------------------------------

// qin builds a quiet-mode input from a request and two YAML objects. A
// PATCH gets the body a careful client would send: only what changes (a
// merge patch, or a strategic merge patch addressing containers by name);
// cases about the body set their own. Annotations under example.com are
// the person's.
func qin(t *testing.T, method, url, before, after string, mod ...func(*Input)) (*Input, []Finding) {
	t.Helper()
	in := &Input{Req: rq(method, url, "{}"), Sim: &simulate.Simulation{}, AutoscalersRead: true}
	if before != "" {
		in.Sim.Before = obj(t, before)
		in.Sim.BeforeRV = kobj.Str(in.Sim.Before, "metadata", "resourceVersion")
	}
	if after != "" {
		in.Sim.After = obj(t, after)
	}
	if in.Sim.BeforeRV == "" && in.Sim.Before != nil && in.Sim.After != nil && kobj.Str(in.Sim.After, "metadata", "resourceVersion") == "" {
		// A fixture without resourceVersions: as a dry run answers, the same.
		for _, o := range []map[string]any{in.Sim.Before, in.Sim.After} {
			if md := kobj.Map(o, "metadata"); md != nil {
				md["resourceVersion"] = "1"
			}
		}
		in.Sim.BeforeRV = "1"
	}
	in.AnnotationDomains = []string{"example.com"}
	in.QuietNamespaces = []string{"shop"}
	in.ReplicaSetsRead = true
	switch method {
	case "PATCH":
		in.Req.ContentType, in.Req.Body = autoBody(in)
	case "PUT":
		in.Req.ContentType = "application/json"
		in.Req.Body, _ = json.Marshal(in.Sim.After)
	}
	if in.Req.Subresource == "scale" {
		in.ScaleTarget = obj(t, qd(nil))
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
  annotations: {example.com/team: shop}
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
// (A dry run answers with the stored resourceVersion: it is not among
// them.)
var serverNoise = chain(rep("generation: 4", "generation: 5"),
	rep(`time: "2026-11-29T10:00:00Z"`, `time: "2026-11-29T10:05:00Z"`), rep("readyReplicas: 3", "readyReplicas: 2"))

func TestQuietShapes(t *testing.T) {
	before := qd(nil)
	wantQuiet(t, "annotation added", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(chain(serverNoise, rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: shop, example.com/owner: alice}")))))
	wantQuiet(t, "annotation changed", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: checkout}"))))
	wantQuiet(t, "annotation removed", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {example.com/team: shop}", "annotations: {}"))))
	wantQuiet(t, "annotation with a domain of one's own", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: shop, example.com/ticket: OPS-1}"))))
	wantQuiet(t, "annotation by a strategic merge patch without directives", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: checkout}")),
		func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"metadata":{"annotations":{"example.com/team":"checkout"}}}`)
		}))
	wantQuiet(t, "annotation on a StatefulSet", ShapeAnnotation, quiet(t, "", "PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/web", stsOf(before), stsOf(qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: checkout}")))))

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
	wantAsk(t, "an init container image (review round 6)", quiet(t, "", "PATCH", qURL, before, qd(chain(rep("web:1.4.2", "web:1.5.0"), rep("migrate:1.4.2", "migrate:1.5.0")))), "initContainers")
	wantQuiet(t, "a version with a suffix", ShapeImageTag, quiet(t, "", "PATCH", qURL, qd(rep("web:1.4.2", "web:1.4.2-alpine")), qd(rep("web:1.4.2", "web:1.4.10-alpine"))))
	wantQuiet(t, "kubectl set image ($setElementOrder with the merge key only)", ShapeImageTag, quiet(t, "", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
		in.Req.ContentType = "application/strategic-merge-patch+json"
		in.Req.Body = []byte(`{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"web"}],"containers":[{"image":"registry.example.com/shop/web:1.4.3","name":"web"}]}}}}`)
	}))
	if v := quiet(t, "", "PATCH", qURL, before, qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: checkout}"))); len(v.Values) != 1 || v.Values[0].Old != "shop" || v.Values[0].New != "checkout" {
		t.Errorf("values %+v", v.Values)
	}
}

func stsOf(d string) string {
	return strings.NewReplacer("kind: Deployment", "kind: StatefulSet", "  strategy: {type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}\n", "").Replace(d)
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
	rec := func(owner string) map[string]any {
		an := map[string]any{"example.com/team": "shop"}
		if owner != "" {
			an["example.com/owner"] = owner
		}
		return map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "shop", "annotations": an}}
	}
	withOwner := func(o string) string {
		return qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: shop, example.com/owner: "+o+"}"))
	}
	before := lastApplied(t, withOwner("alice"), rec("alice"))
	after := lastApplied(t, withOwner("bob"), rec("bob"))
	wantQuiet(t, "kubectl apply of an annotation", ShapeAnnotation, quiet(t, "", "PATCH", qURL, before, after))

	// The record says more than the object: the next apply would decide on
	// fields nobody saw.
	forged := rec("bob")
	forged["metadata"].(map[string]any)["labels"] = map[string]any{"x": "y"}
	wantAsk(t, "a record that changes more than the object", quiet(t, "", "PATCH", qURL, before, lastApplied(t, withOwner("bob"), forged)), "last-applied", "labels")
	dropped := rec("bob")
	delete(dropped["metadata"].(map[string]any)["annotations"].(map[string]any), "example.com/team")
	wantAsk(t, "a record that drops a field", quiet(t, "", "PATCH", qURL, before, lastApplied(t, withOwner("bob"), dropped)), "last-applied")
	wantAsk(t, "a record written for the first time", quiet(t, "", "PATCH", qURL, withOwner("alice"), after), "last-applied")
	wantAsk(t, "only the record changes", quiet(t, "", "PATCH", qURL, before, lastApplied(t, withOwner("alice"), rec("carol"))))
}

// The adversarial cases: each must be asked.
func TestQuietAsks(t *testing.T) {
	before := qd(nil)
	ann := func(kv string) func(string) string {
		return rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: shop, "+kv+"}")
	}
	hpa := func(in *Input) { in.Autoscalers = []blast.Autoscaler{{Name: "web", Min: 2, Max: 10}} }
	noHPARead := func(in *Input) { in.AutoscalersRead = false }
	cases := []struct {
		name, method, url, before, after string
		mod                              func(*Input)
		why                              string
	}{
		// An allowed field and a forbidden one in one patch.
		{"annotation and a label", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("labels: {app: web}", "labels: {app: web, tier: x}"))), nil, "metadata.labels.tier"},
		{"image tag and replicas", "PATCH", qURL, before, qd(chain(rep("web:1.4.2", "web:1.4.3"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "not one quiet change"},
		{"image tag and an env var", "PATCH", qURL, before, qd(rep(`image: "registry.example.com/shop/web:1.4.2"`, `image: "registry.example.com/shop/web:1.4.3"`+"\n          env: [{name: DEBUG, value: \"1\"}]")), nil, "env"},
		{"annotation and ConfigMap data", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "uid: u-2,", "uid: u-2, annotations: {note: x},", 1), nil, ""},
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
		{"aws-auth outside kube-system", "PATCH", "/api/v1/namespaces/shop/configmaps/aws-auth", strings.Replace(qcm, "app-settings", "aws-auth", 1), strings.Replace(strings.Replace(qcm, "app-settings", "aws-auth", 1), "LOG_LEVEL: info", "mapRoles: x", 1), nil, ""},
		{"coredns outside kube-system", "PATCH", "/api/v1/namespaces/shop/configmaps/coredns", strings.Replace(qcm, "app-settings", "coredns", 1), strings.Replace(strings.Replace(qcm, "app-settings", "coredns", 1), "LOG_LEVEL: info", "LOG_LEVEL: x", 1), nil, ""},
		{"ConfigMap in kube-system", "PATCH", "/api/v1/namespaces/kube-system/configmaps/app-settings", strings.Replace(qcm, "shop", "kube-system", 1), strings.Replace(strings.Replace(qcm, "shop", "kube-system", 1), "info", "debug", 1), nil, "kube-system"},
		{"argocd's RBAC ConfigMap", "PATCH", "/api/v1/namespaces/argocd/configmaps/argocd-rbac-cm", strings.Replace(qcm, "shop", "argocd", 1), strings.Replace(strings.Replace(qcm, "shop", "argocd", 1), "info", "debug", 1), nil, "argocd"},
		{"a mesh namespace", "PATCH", "/api/v1/namespaces/istio-system/configmaps/app-settings", strings.Replace(qcm, "shop", "istio-system", 1), strings.Replace(strings.Replace(qcm, "shop", "istio-system", 1), "info", "debug", 1), nil, "istio-system"},
		{"kube-root-ca.crt", "PATCH", "/api/v1/namespaces/shop/configmaps/kube-root-ca.crt", strings.Replace(qcm, "app-settings", "kube-root-ca.crt", 1), strings.Replace(strings.Replace(qcm, "app-settings", "kube-root-ca.crt", 1), "info", "debug", 1), nil, ""},
		// Images.
		{"another registry", "PATCH", qURL, before, qd(rep("registry.example.com/shop/web:1.4.2", "evil.example.net/shop/web:1.4.3")), nil, "registry or repository"},
		{"another repository", "PATCH", qURL, before, qd(rep("registry.example.com/shop/web:1.4.2", "registry.example.com/other/web:1.4.3")), nil, "registry or repository"},
		{"same tag, other registry", "PATCH", qURL, before, qd(rep("registry.example.com/shop/web:1.4.2", "docker.io/shop/web:1.4.2")), nil, "registry or repository"},
		{"to latest", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:latest")), nil, "KB123"},
		{"to no tag", "PATCH", qURL, before, qd(rep("web:1.4.2\"", "web\"")), nil, "KB123"},
		{"to a digest", "PATCH", qURL, before, qd(rep("web:1.4.2", "web@sha256:"+strings.Repeat("a", 64))), nil, "digest"},
		{"tag and digest", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3@sha256:"+strings.Repeat("a", 64))), nil, "digest"},
		{"a word tag", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:stable")), nil, "two numbers"},
		{"image on a Pod", "PATCH", "/api/v1/namespaces/shop/pods/web-1",
			"apiVersion: v1\nkind: Pod\nmetadata: {name: web-1, namespace: shop, uid: p}\nspec: {containers: [{name: web, image: \"nginx:1.25\"}]}\n",
			"apiVersion: v1\nkind: Pod\nmetadata: {name: web-1, namespace: shop, uid: p}\nspec: {containers: [{name: web, image: \"nginx:1.26\"}]}\n", nil, ""},
		{"image with Recreate", "PATCH", qURL, qd(rep("{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}", "{type: Recreate}")),
			qd(chain(rep("{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}", "{type: Recreate}"), rep("web:1.4.2", "web:1.4.3"))), nil, "KB115"},
		// Replicas.
		{"StatefulSet scale up", "PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/db", sts("2"), sts("3"), nil, "Deployments only"},
		{"scale up under an autoscaler", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 4\n  selector")), hpa, "web targets it"},
		{"scale up when the autoscalers could not be read", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 4\n  selector")), noHPARead, "could not be read"},
		{"from 0", "PATCH", qURL, qd(rep("replicas: 3\n  selector", "replicas: 0\n  selector")), qd(rep("replicas: 3\n  selector", "replicas: 1\n  selector")), nil, "scaled to 0"},
		{"too many", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 7\n  selector")), nil, "in all"},
		{"scale down", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 2\n  selector")), nil, "do not go up"},
		// Field owners: server-side apply taking fields.
		{"server-side apply takes a field", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep(`fieldsV1: {"f:spec": {"f:template"`, `fieldsV1: {"f:metadata": {"f:labels": {}}, "f:spec": {"f:template"`))), nil, "more fields to own"},
		{"a new server-side apply owner", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("managedFields:\n", "managedFields:\n    - {manager: agent, operation: Apply, apiVersion: apps/v1, fieldsType: FieldsV1, fieldsV1: {\"f:metadata\": {\"f:annotations\": {\"f:owner\": {}}}}}\n"))), nil, "makes agent an owner"},
		{"an owner's apiVersion changes", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("operation: Apply, apiVersion: apps/v1", "operation: Apply, apiVersion: apps/v1beta2"))), nil, "owner of fields"},
		// Subresources and other verbs.
		{"a /status patch", "PATCH", qURL + "/status", before, qd(rep("readyReplicas: 3", "readyReplicas: 9")), nil, "/status"},
		{"a create", "POST", "/apis/apps/v1/namespaces/shop/deployments", "", before, nil, "create"},
		{"a delete", "DELETE", cmURL, qcm, qcm, func(in *Input) { in.Blast = &blast.Blast{Total: 1} }, "delete"},
		{"a namespaced write with no namespace", "PATCH", "/api/v1/nodes/n1", "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\n", "apiVersion: v1\nkind: Node\nmetadata: {name: n1, annotations: {a: b}}\n", nil, "not in a namespace"},
		// ownerReferences and finalizers alongside an allowed change.
		{"ownerReferences alongside", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("  uid: u-1\n", "  uid: u-1\n  ownerReferences: [{apiVersion: v1, kind: ConfigMap, name: x, uid: y}]\n"))), nil, "ownerReferences"},
		{"finalizers alongside", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "uid: u-2,", "uid: u-2, finalizers: [example.com/hold],", 1), nil, ""},
		{"a finalizer removed alongside", "PATCH", cmURL, strings.Replace(qcm, "uid: u-2,", "uid: u-2, finalizers: [example.com/hold],", 1), strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), nil, ""},
		// A webhook's mutation shows in the dry run.
		{"a webhook adds a sidecar", "PATCH", qURL, before, qd(chain(rep("web:1.4.2", "web:1.4.3"), rep("      initContainers:", "        - {name: proxy, image: \"mesh/proxy:2.0\"}\n      initContainers:"))), nil, "containers"},
		{"a webhook adds a label", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "uid: u-2,", "uid: u-2, labels: {mutated: \"true\"},", 1), nil, ""},
		{"a webhook changes the uid (another object)", "PATCH", cmURL, qcm, strings.Replace(strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), "u-2", "u-3", 1), nil, ""},
		// Nothing could be checked.
		{"dry run failed", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Sim.Err = errors.New("timeout") }, ""},
		{"aggregated API", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Req.Aggregated = "v1beta1.metrics.k8s.io" }, ""},
		{"dry run refused", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Sim.Rejected = &simulate.Rejection{Code: 422} }, ""},
		{"server-side apply that creates", "PATCH", cmURL, qcm, strings.Replace(qcm, "info", "debug", 1), func(in *Input) { in.Req.Creates = true }, ""},
		{"an object being deleted", "PATCH", cmURL, strings.Replace(qcm, "uid: u-2,", "uid: u-2, deletionTimestamp: \"2026-11-29T10:00:00Z\",", 1), strings.Replace(strings.Replace(qcm, "uid: u-2,", "uid: u-2, deletionTimestamp: \"2026-11-29T10:00:00Z\",", 1), "info", "debug", 1), nil, ""},
		{"a dry-run-only write", "PATCH", cmURL + "?dryRun=All", qcm, strings.Replace(qcm, "info", "debug", 1), nil, ""},
		{"no change at all", "PATCH", cmURL, qcm, qcm, nil, ""},
		{"a status change on a ConfigMap-like kind", "PATCH", cmURL, qcm, qcm + "status: {x: 1}\n", nil, ""},
		// The same, on a Deployment annotation (a recognised shape) with a
		// forbidden change next to it.
		{"finalizers alongside an annotation", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("  uid: u-1\n", "  uid: u-1\n  finalizers: [example.com/hold]\n"))), nil, "finalizers"},
		{"a webhook adds a label to an annotation write", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("labels: {app: web}", "labels: {app: web, mutated: \"true\"}"))), nil, "labels"},
		{"another uid", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("uid: u-1", "uid: u-9"))), nil, "uid"},
		{"dry run failed (Deployment)", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.Sim.Err = errors.New("timeout") }, "did not finish"},
		{"aggregated API (Deployment)", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.Req.Aggregated = "v1.example.io" }, "aggregated"},
		{"server-side apply that creates (Deployment)", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.Req.Creates = true }, "create"},
		// The body must fix what is stored (round 1 of the review: a JSON
		// patch copied an annotation into the image after the dry run).
		{"a JSON patch", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/json-patch+json"
			in.Req.Body = []byte(`[{"op":"copy","from":"/metadata/annotations/src","path":"/spec/template/spec/containers/0/image"}]`)
		}, "JSON patch"},
		{"a strategic merge patch with $patch", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"metadata":{"annotations":{"$patch":"replace","team":"shop","owner":"alice"}}}`)
		}, "$patch"},
		{"$setElementOrder with a value in an entry", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"web","image":"evil:6.6.6"}],"containers":[{"name":"web","image":"registry.example.com/shop/web:1.4.3"}]}}}}`)
		}, "$setElementOrder/containers"},
		{"$setElementOrder next to $patch", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"web"}],"containers":[{"name":"web","image":"registry.example.com/shop/web:1.4.3","$patch":"replace"}]}}}}`)
		}, "$patch"},
		{"$setElementOrder in a merge patch", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"web"}]}}}}`)
		}, "$setElementOrder"},
		// Review round 2: a body that also sends current values of other
		// fields would undo a change made between the dry run and the write.
		{"an annotation and privileged: true already stored", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"metadata":{"annotations":{"example.com/owner":"alice"}},"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"privileged":true}}]}}}}`)
		}, "also sends spec.template.spec.containers.0.securityContext.privileged"},
		{"an annotation and replicas already stored", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) {
			in.Req.Body = []byte(`{"metadata":{"annotations":{"example.com/owner":"alice"}},"spec":{"replicas":3}}`)
		}, "also sends spec.replicas"},
		{"an image and the stored replicas", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"web","image":"registry.example.com/shop/web:1.4.3"}]}}}}`)
		}, "also sends spec.replicas"},
		{"a merge patch that sends the whole container list", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"registry.example.com/shop/web:1.4.3"}]}}}}`)
		}, "also sends spec.template.spec.containers"},
		{"a container the dry run does not have", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"containers":[{"name":"ghost","image":"x:1.0"}]}}}}`)
		}, "does not have"},
		{"a server-side apply", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.Req.ContentType = "application/apply-patch+yaml" }, "server-side apply"},
		{"the dry run ran on another resourceVersion", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep(`resourceVersion: "10"`, `resourceVersion: "12"`))), nil, "between kube-belay's read and its dry run"},
		// Annotation keys real tools act on (review round 2), and keys
		// outside the named domains.
		{"janitor/ttl", "PATCH", qURL, before, qd(ann("janitor/ttl: 5m")), nil, "not a domain you named"},
		{"litmuschaos", "PATCH", qURL, before, qd(ann("litmuschaos.io/chaos: \"true\"")), nil, "not a domain you named"},
		{"polaris", "PATCH", qURL, before, qd(ann("polaris.fairwinds.com/exempt: \"true\"")), nil, "not a domain you named"},
		{"a subdomain of a named domain", "PATCH", qURL, before, qd(ann("team.example.com/owner: alice")), nil, "not a domain you named"},
		{"unprefixed", "PATCH", qURL, before, qd(ann("owner: alice")), nil, "no domain prefix"},
		// Images: only upgrades of the same form (review round 2).
		{"a downgrade", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.0.0")), nil, "lower version"},
		{"a -debug build", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3-debug")), nil, "another form"},
		{"a v prefix added", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:v1.4.3")), nil, "another form"},
		{"the same version", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.2.0")), nil, "same version"},
		// Scale: against the lower of base and now; priority, host ports.
		{"scale past the current replicas when the base is higher", "PATCH", qURL, qd(rep("replicas: 3\n  selector", "replicas: 2\n  selector")), qd(rep("replicas: 3\n  selector", "replicas: 20\n  selector")), func(in *Input) { in.ScaleBase = 11 }, "in all"},
		{"scale with a priorityClassName", "PATCH", qURL, qd(rep("      initContainers:", "      priorityClassName: high\n      initContainers:")), qd(chain(rep("      initContainers:", "      priorityClassName: high\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "priorityClassName"},
		{"scale with a hostPort", "PATCH", qURL, qd(rep("          resources: {limits: {memory: 512Mi}}", "          resources: {limits: {memory: 512Mi}}\n          ports: [{containerPort: 80, hostPort: 80}]")), qd(chain(rep("          resources: {limits: {memory: 512Mi}}", "          resources: {limits: {memory: 512Mi}}\n          ports: [{containerPort: 80, hostPort: 80}]"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "hostPort"},
		{"scale with hostNetwork", "PATCH", qURL, qd(rep("      initContainers:", "      hostNetwork: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      hostNetwork: true\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, ""},
		{"an update without a resourceVersion", "PUT", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.Req.Body = []byte(`{"metadata":{"name":"web"}}`) }, "whole object"},
		{"an update with another resourceVersion", "PUT", qURL, before, qd(ann("example.com/owner: alice")), nil, "whole object"},
		{"an unknown patch type", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.Req.ContentType = "application/x-weird" }, "does not read"},
		// ConfigMaps are no shape at all now (round 1: data is code).
		{"ConfigMap data", "PATCH", cmURL, qcm, strings.Replace(qcm, "LOG_LEVEL: info", "LOG_LEVEL: debug", 1), nil, "data.LOG_LEVEL"},
		{"ConfigMap annotation", "PATCH", cmURL, qcm, strings.Replace(qcm, "uid: u-2,", "uid: u-2, annotations: {note: x},", 1), nil, "only on Deployments and StatefulSets"},
		{"ConfigMap annotation k8s-sidecar reads", "PATCH", cmURL, qcm, strings.Replace(qcm, "uid: u-2,", "uid: u-2, annotations: {k8s-sidecar-target-directory: /etc},", 1), nil, ""},
		// DaemonSets are no shape (the API server bumps an annotation).
		{"DaemonSet image", "PATCH", "/apis/apps/v1/namespaces/shop/daemonsets/web", strings.Replace(before, "kind: Deployment", "kind: DaemonSet", 1), strings.Replace(qd(rep("web:1.4.2", "web:1.4.3")), "kind: Deployment", "kind: DaemonSet", 1), nil, ""},
		{"DaemonSet annotation", "PATCH", "/apis/apps/v1/namespaces/shop/daemonsets/web", strings.Replace(before, "kind: Deployment", "kind: DaemonSet", 1), strings.Replace(qd(ann("example.com/owner: alice")), "kind: Deployment", "kind: DaemonSet", 1), nil, "only on Deployments and StatefulSets"},
		{"deprecated.daemonset.template.generation on a Deployment", "PATCH", qURL, before, qd(ann("deprecated.daemonset.template.generation: \"1\"")), nil, "no domain prefix"},
		{"StatefulSet image", "PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/web", stsOf(before), stsOf(qd(rep("web:1.4.2", "web:1.4.3"))), nil, "Deployments only"},
		// Tags that name a moving line of releases.
		{"node:20", "PATCH", qURL, qd(rep("registry.example.com/shop/web:1.4.2", "node:18")), qd(rep("registry.example.com/shop/web:1.4.2", "node:20")), nil, "two numbers"},
		{"alpine:3", "PATCH", qURL, qd(rep("registry.example.com/shop/web:1.4.2", "alpine:3.19")), qd(rep("registry.example.com/shop/web:1.4.2", "alpine:3")), nil, "two numbers"},
		{"stable-2", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:stable-2")), nil, "two numbers"},
		// Scale ups: Recreate, a claim, the session's total.
		{"scale up with Recreate", "PATCH", qURL, qd(rep("{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}", "{type: Recreate}")), qd(chain(rep("{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}", "{type: Recreate}"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "Recreate"},
		{"scale up of pods with a claim", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "persistentVolumeClaim volume"},
		{"scale up past the session's total", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 5\n  selector")), func(in *Input) { in.ScaleBase = 2 }, "first saw it"},
		{"/scale when the Deployment could not be read", "PATCH", qURL + "/scale", "apiVersion: autoscaling/v1\nkind: Scale\nmetadata: {name: web, namespace: shop, uid: u-1}\nspec: {replicas: 3}\n", "apiVersion: autoscaling/v1\nkind: Scale\nmetadata: {name: web, namespace: shop, uid: u-1}\nspec: {replicas: 4}\n", func(in *Input) { in.ScaleTarget = nil }, "could not be read"},
		// Field owners: any change of an Apply owner asks, a loss too.
		{"an apply owner loses a field", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep(`fieldsV1: {"f:spec": {"f:template": {"f:spec": {"f:containers": {}}}}}`, `fieldsV1: {"f:spec": {"f:template": {}}}`))), nil, "loses the field"},
		{"an apply owner is gone", "PATCH", qURL, before, qd(chain(ann("example.com/owner: alice"), rep("operation: Apply", "operation: Update"))), nil, "loses every field"},
		// Review round 3.
		{"$setElementOrder for a list the patch does not send", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"$setElementOrder/initContainers":[{"name":"migrate"}],"containers":[{"name":"web","image":"registry.example.com/shop/web:1.4.3"}]}}}}`)
		}, "sends no entries of"},
		{"$setElementOrder that changes the order", "PATCH", qURL, qd(rep("      initContainers:", "        - {name: side, image: \"x:1.0\"}\n      initContainers:")), qd(chain(rep("      initContainers:", "        - {name: side, image: \"x:1.0\"}\n      initContainers:"), rep("name: web\n          image: \"registry.example.com/shop/web:1.4.2\"", "name: web\n          image: \"registry.example.com/shop/web:1.4.3\""))), func(in *Input) {
			cs := in.Sim.After["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
			l := cs["containers"].([]any)
			cs["containers"] = []any{l[1], l[0]}
			in.Req.ContentType = "application/strategic-merge-patch+json"
			in.Req.Body = []byte(`{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"side"},{"name":"web"}],"containers":[{"name":"web","image":"registry.example.com/shop/web:1.4.3"}]}}}}`)
		}, ""},
		{"a repeated key", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) {
			in.Req.Body = []byte(`{"metadata":{"annotations":{"example.com/owner":"alice"}},"metadata":{"annotations":{"example.com/owner":"alice"}}}`)
		}, "repeats a key"},
		{"another resourceVersion in the body", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) {
			in.Req.Body = []byte(`{"metadata":{"resourceVersion":"9","annotations":{"example.com/owner":"alice"}}}`)
		}, "resourceVersion other than"},
		{"an escape in an annotation value", "PATCH", qURL, before, qd(ann("example.com/owner: \"a\\e[2Kb\"")), nil, "control or invisible"},
		{"a major upgrade", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:2.0.0")), nil, "major"},
		{"an image upgrade of pods with a claim", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "irreversible data migrations"},
		// Review round 5.
		{"image of pods on nfs", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: d, nfs: {server: n, path: /pg}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: d, nfs: {server: n, path: /pg}}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "nfs volume"},
		{"scale of pods on hostPath", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: d, hostPath: {path: /srv}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: d, hostPath: {path: /srv}}]\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "hostPath volume"},
		{"a projected service account token", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: d, projected: {sources: [{serviceAccountToken: {path: t}}]}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: d, projected: {sources: [{serviceAccountToken: {path: t}}]}}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "projected serviceAccountToken"},
		{"image of a paused Deployment", "PATCH", qURL, qd(rep("  replicas: 3\n", "  replicas: 3\n  paused: true\n")), qd(chain(rep("  replicas: 3\n", "  replicas: 3\n  paused: true\n"), rep("web:1.4.2", "web:1.4.3"))), nil, "paused"},
		{"one pod, maxSurge 0, maxUnavailable 25%", "PATCH", qURL, qd(chain(rep("replicas: 3\n  selector", "replicas: 1\n  selector"), rep("{maxUnavailable: 25%, maxSurge: 25%}", "{maxUnavailable: 25%, maxSurge: 0}"))), qd(chain(rep("replicas: 3\n  selector", "replicas: 1\n  selector"), rep("{maxUnavailable: 25%, maxSurge: 25%}", "{maxUnavailable: 25%, maxSurge: 0}"), rep("web:1.4.2", "web:1.4.3"))), nil, ""},
		{"scale from 1", "PATCH", qURL, qd(rep("replicas: 3\n  selector", "replicas: 1\n  selector")), qd(rep("replicas: 3\n  selector", "replicas: 2\n  selector")), nil, "one pod"},
		{"scale with maxSurge 0", "PATCH", qURL, qd(rep("{maxUnavailable: 25%, maxSurge: 25%}", "{maxUnavailable: 1, maxSurge: 0}")), qd(chain(rep("{maxUnavailable: 25%, maxSurge: 25%}", "{maxUnavailable: 1, maxSurge: 0}"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "maxSurge resolves to 0"},
		{"scale past the session's pod budget", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 6\n  selector")), func(in *Input) { left := int64(2); in.ScaleBudget = &left }, "pods a session"},
		// Review round 6: the template around the diff, on an allowlist.
		{"hostPID (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      hostPID: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      hostPID: true\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "hostPID"},
		{"hostPID (image)", "PATCH", qURL, qd(rep("      initContainers:", "      hostPID: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      hostPID: true\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, ""},
		{"hostIPC (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      hostIPC: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      hostIPC: true\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "hostIPC"},
		{"hostIPC (image)", "PATCH", qURL, qd(rep("      initContainers:", "      hostIPC: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      hostIPC: true\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, ""},
		{"a priority class (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      priorityClassName: high\n      initContainers:")), qd(chain(rep("      initContainers:", "      priorityClassName: high\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "priorityClassName"},
		{"a priority class (image)", "PATCH", qURL, qd(rep("      initContainers:", "      priorityClassName: high\n      initContainers:")), qd(chain(rep("      initContainers:", "      priorityClassName: high\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "priorityClassName"},
		{"a runtime class (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      runtimeClassName: gvisor\n      initContainers:")), qd(chain(rep("      initContainers:", "      runtimeClassName: gvisor\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "runtimeClassName"},
		{"a runtime class (image)", "PATCH", qURL, qd(rep("      initContainers:", "      runtimeClassName: gvisor\n      initContainers:")), qd(chain(rep("      initContainers:", "      runtimeClassName: gvisor\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "runtimeClassName"},
		{"a shared resource claim (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      resourceClaims: [{name: gpu, resourceClaimName: shared}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      resourceClaims: [{name: gpu, resourceClaimName: shared}]\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "resourceClaims"},
		{"a shared resource claim (image)", "PATCH", qURL, qd(rep("      initContainers:", "      resourceClaims: [{name: gpu, resourceClaimName: shared}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      resourceClaims: [{name: gpu, resourceClaimName: shared}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "resourceClaims"},
		{"a control-plane nodeSelector (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      nodeSelector: {node-role.kubernetes.io/control-plane: \"\"}\n      initContainers:")), qd(chain(rep("      initContainers:", "      nodeSelector: {node-role.kubernetes.io/control-plane: \"\"}\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "control-plane"},
		{"a control-plane nodeSelector (image)", "PATCH", qURL, qd(rep("      initContainers:", "      nodeSelector: {node-role.kubernetes.io/control-plane: \"\"}\n      initContainers:")), qd(chain(rep("      initContainers:", "      nodeSelector: {node-role.kubernetes.io/control-plane: \"\"}\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "control-plane"},
		{"a toleration of every taint (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      tolerations: [{operator: Exists}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      tolerations: [{operator: Exists}]\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "every taint"},
		{"a toleration of every taint (image)", "PATCH", qURL, qd(rep("      initContainers:", "      tolerations: [{operator: Exists}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      tolerations: [{operator: Exists}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "every taint"},
		{"an unknown key from a newer API (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      someNewField: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      someNewField: true\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "someNewField"},
		{"an unknown key from a newer API (image)", "PATCH", qURL, qd(rep("      initContainers:", "      someNewField: true\n      initContainers:")), qd(chain(rep("      initContainers:", "      someNewField: true\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "someNewField"},
		{"an image volume (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: v, image: {reference: \"r/d:1.0\"}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: v, image: {reference: \"r/d:1.0\"}}]\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "image volume"},
		{"an image volume (image)", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: v, image: {reference: \"r/d:1.0\"}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: v, image: {reference: \"r/d:1.0\"}}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "image volume"},
		{"a projected trust bundle (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: v, projected: {sources: [{clusterTrustBundle: {signerName: s, path: b}}]}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: v, projected: {sources: [{clusterTrustBundle: {signerName: s, path: b}}]}}]\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "clusterTrustBundle"},
		{"a projected trust bundle (image)", "PATCH", qURL, qd(rep("      initContainers:", "      volumes: [{name: v, projected: {sources: [{clusterTrustBundle: {signerName: s, path: b}}]}}]\n      initContainers:")), qd(chain(rep("      initContainers:", "      volumes: [{name: v, projected: {sources: [{clusterTrustBundle: {signerName: s, path: b}}]}}]\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "clusterTrustBundle"},
		{"another scheduler (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      schedulerName: mine\n      initContainers:")), qd(chain(rep("      initContainers:", "      schedulerName: mine\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "schedulerName"},
		{"another scheduler (image)", "PATCH", qURL, qd(rep("      initContainers:", "      schedulerName: mine\n      initContainers:")), qd(chain(rep("      initContainers:", "      schedulerName: mine\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "schedulerName"},
		{"dnsPolicy None (scale)", "PATCH", qURL, qd(rep("      initContainers:", "      dnsPolicy: None\n      initContainers:")), qd(chain(rep("      initContainers:", "      dnsPolicy: None\n      initContainers:"), rep("replicas: 3\n  selector", "replicas: 4\n  selector"))), nil, "dnsPolicy"},
		{"dnsPolicy None (image)", "PATCH", qURL, qd(rep("      initContainers:", "      dnsPolicy: None\n      initContainers:")), qd(chain(rep("      initContainers:", "      dnsPolicy: None\n      initContainers:"), rep("web:1.4.2", "web:1.4.3"))), nil, "dnsPolicy"},
		{"a capability added", "PATCH", qURL, qd(rep("          resources: {limits: {memory: 512Mi}}", "          securityContext: {capabilities: {add: [SYS_ADMIN]}}")), qd(chain(rep("          resources: {limits: {memory: 512Mi}}", "          securityContext: {capabilities: {add: [SYS_ADMIN]}}"), rep("web:1.4.2", "web:1.4.3"))), nil, ""},
		{"privileged", "PATCH", qURL, qd(rep("          resources: {limits: {memory: 512Mi}}", "          securityContext: {privileged: true}")), qd(chain(rep("          resources: {limits: {memory: 512Mi}}", "          securityContext: {privileged: true}"), rep("web:1.4.2", "web:1.4.3"))), nil, ""},
		{"a hostPort", "PATCH", qURL, qd(rep("          resources: {limits: {memory: 512Mi}}", "          ports: [{containerPort: 80, hostPort: 80}]")), qd(chain(rep("          resources: {limits: {memory: 512Mi}}", "          ports: [{containerPort: 80, hostPort: 80}]"), rep("web:1.4.2", "web:1.4.3"))), nil, "hostPort"},
		{"a resource claim in the container", "PATCH", qURL, qd(rep("          resources: {limits: {memory: 512Mi}}", "          resources: {claims: [{name: gpu}]}")), qd(chain(rep("          resources: {limits: {memory: 512Mi}}", "          resources: {claims: [{name: gpu}]}"), rep("web:1.4.2", "web:1.4.3"))), nil, "claims"},
		{"mount propagation", "PATCH", qURL, qd(rep("          resources: {limits: {memory: 512Mi}}", "          volumeMounts: [{name: t, mountPath: /x, mountPropagation: Bidirectional}]")), qd(chain(rep("          resources: {limits: {memory: 512Mi}}", "          volumeMounts: [{name: t, mountPath: /x, mountPropagation: Bidirectional}]"), rep("web:1.4.2", "web:1.4.3"))), nil, "mountPropagation"},
		{"a namespace not named", "PATCH", qURL, before, qd(ann("example.com/owner: alice")), func(in *Input) { in.QuietNamespaces = []string{"other"} }, "--quiet-namespace"},
		{"a paused Deployment's scale up", "PATCH", qURL, qd(rep("  replicas: 3\n", "  replicas: 3\n  paused: true\n")), qd(chain(rep("  replicas: 3\n", "  replicas: 3\n  paused: true\n"), rep("replicas: 3\n  paused", "replicas: 4\n  paused"))), nil, "paused"},
		{"ReplicaSets unreadable", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 4\n  selector")), func(in *Input) { in.ReplicaSetsRead = false }, "ReplicaSets"},
		{"two ReplicaSets with pods", "PATCH", qURL, before, qd(rep("web:1.4.2", "web:1.4.3")), func(in *Input) {
			in.ReplicaSets = []map[string]any{{"spec": map[string]any{"replicas": float64(1)}}, {"spec": map[string]any{"replicas": float64(2)}}}
		}, "rollout is in progress"},
		{"the running ReplicaSet on another template", "PATCH", qURL, before, qd(rep("replicas: 3\n  selector", "replicas: 4\n  selector")), func(in *Input) {
			in.ReplicaSets = []map[string]any{{"spec": map[string]any{"replicas": float64(3), "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web", "pod-template-hash": "x"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "old:1.0"}}}}}}}
		}, "not on the Deployment's current template"},
		// Review round 7.
		{"a timeout query", "PATCH", qURL + "?timeout=1ms", before, qd(rep("web:1.4.2", "web:1.4.3")), nil, "query parameter timeout"},
		{"an unknown query", "PATCH", qURL + "?force=true", before, qd(rep("web:1.4.2", "web:1.4.3")), nil, "query parameter force"},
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
	in, _ := qin(t, "PATCH", qURL, qd(nil), qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: checkout}")))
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
		{"registry.example.com:5000/a/b:v2.0", "registry.example.com:5000/a/b:v2.1.4", true},
		{"registry.example.com:5000/a/b:v2.0", "registry.example.com:5000/a/b:v3.0", false},
		{"postgres:15.4", "postgres:16.0", false},
		{"nginx:1.99999999999", "nginx:1.2", false},
		{"app:0.1", "app:0.99", false},
		{"app:0.1.2", "app:0.1.3", true},
		{"app:v0.4.0", "app:v0.5.0", false},
		{"registry.example.com:5000/a/b:v2.0", "registry.example.com:5001/a/b:v3.0", false},
		{"nginx:1.25-alpine", "nginx:1.26.0-alpine", true},
		{"nginx:1.25", "nginx:1.26.0-alpine", false},
		{"nginx:1.25.3", "nginx:1.25.2", false},
		{"nginx:1.9", "nginx:1.10", true},
		{"node:18", "node:20", false},
		{"alpine:3.19", "alpine:3", false},
		{"nginx:1.25", "nginx:stable-2", false},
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

// Recognised changes that only a finding makes ask. They are evaluated
// here, so TestMain sees them too (findingGated).
func TestQuietFindingGated(t *testing.T) {
	before := qd(nil)
	for _, c := range []struct {
		name, id      string
		before, after string
		mod           func(*Input)
	}{
		{"a server warning, annotation", "KB153", before, qd(rep("annotations: {example.com/team: shop}", "annotations: {example.com/team: checkout}")), func(in *Input) { in.Sim.Warnings = []string{"deprecated"} }},
	} {
		mods := []func(*Input){}
		if c.mod != nil {
			mods = append(mods, c.mod)
		}
		in, fs := qin(t, "PATCH", qURL, c.before, c.after, mods...)
		must(t, fs, c.id)
		if Quiet(in, nil).Pass() == false {
			t.Errorf("%s: not a recognised change without the finding: %s", c.name, Quiet(in, nil).Why)
		}
		wantAsk(t, c.name, Quiet(in, fs), c.id)
	}
}

func TestQuietAnnotation(t *testing.T) {
	d := []string{"example.com"}
	for key, ok := range map[string]bool{"kubernetes.io/change-cause": true, "example.com/owner": true, "owner": false, "janitor/ttl": false,
		"team.example.com/x": false, "example.com.evil/x": false, "argocd.argoproj.io/x": false, "Example.com/x": false} {
		if got := QuietAnnotation(key, d) == ""; got != ok {
			t.Errorf("%s: %v (%s)", key, got, QuietAnnotation(key, d))
		}
	}
	if QuietAnnotation("example.com/owner", nil) == "" {
		t.Error("no domain named: asked")
	}
}

func TestCondition(t *testing.T) {
	b, why := Condition([]byte(`{"metadata":{"annotations":{"a":"b"}}}`), "7")
	if why != "" || string(b) != `{"metadata":{"annotations":{"a":"b"},"resourceVersion":"7"}}` {
		t.Fatalf("%s %s", b, why)
	}
	if b, why = Condition([]byte(`{"spec":{"replicas":3}}`), "7"); why != "" || string(b) != `{"metadata":{"resourceVersion":"7"},"spec":{"replicas":3}}` {
		t.Fatalf("%s %s", b, why)
	}
	if _, why = Condition([]byte(`{"metadata":{"resourceVersion":"6"}}`), "7"); why == "" {
		t.Fatal("another resourceVersion kept")
	}
	if b, why = Condition([]byte(`{"metadata":{"resourceVersion":"7"}}`), "7"); why != "" {
		t.Fatalf("%s %s", b, why)
	}
	if _, why = Condition([]byte(`{}`), ""); why == "" {
		t.Fatal("no resourceVersion read")
	}
	if !duplicateKeys([]byte(`{"a":1,"a":2}`)) || !duplicateKeys([]byte(`{"x":{"a":1,"a":2}}`)) || duplicateKeys([]byte(`{"a":{"a":1},"b":[{"a":1},{"a":2}]}`)) {
		t.Fatal("duplicateKeys")
	}
}

// Review round 4, F3: what is sent keeps the agent's numbers as written,
// and a body that is not valid UTF-8 asks rather than being replaced.
func TestConditionKeepsTheAgentsValues(t *testing.T) {
	b, why := Condition([]byte(`{"spec":{"replicas":12345678901234567},"metadata":{"annotations":{"example.com/x":"<a&b>"}}}`), "7")
	if why != "" || !strings.Contains(string(b), `"replicas":12345678901234567`) {
		t.Fatalf("%s %s", b, why)
	}
	var back map[string]any
	if json.Unmarshal(b, &back) != nil || kobj.Str(back, "metadata", "annotations", "example.com/x") != "<a&b>" {
		t.Fatalf("%s", b)
	}
	if _, why = Condition([]byte("{\"metadata\":{\"annotations\":{\"example.com/x\":\"\xff\"}}}"), "7"); why == "" {
		t.Fatal("invalid UTF-8 conditioned")
	}
	if _, why = Condition([]byte(`{"a":1} {"b":2}`), "7"); why == "" {
		t.Fatal("two documents conditioned")
	}
}

// Review round 5: the fenceposts as the Deployment controller resolves
// them, and KB125 on them.
func TestFenceposts(t *testing.T) {
	dep := func(replicas, strategy string) map[string]any {
		return obj(t, "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: w, namespace: shop}\nspec:\n  replicas: "+replicas+"\n  strategy: "+strategy+"\n")
	}
	for _, c := range []struct {
		replicas, strategy string
		surge, unavail     int64
	}{
		{"1", "{type: RollingUpdate}", 1, 0},
		{"1", "{type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: \"25%\"}}", 0, 1},
		{"1", "{type: RollingUpdate, rollingUpdate: {maxSurge: \"0%\", maxUnavailable: \"1%\"}}", 0, 1},
		{"4", "{type: RollingUpdate, rollingUpdate: {maxSurge: \"25%\", maxUnavailable: \"25%\"}}", 1, 1},
		{"10", "{type: RollingUpdate, rollingUpdate: {maxSurge: \"25%\", maxUnavailable: \"25%\"}}", 3, 2},
		{"3", "{type: Recreate}", 0, 3},
	} {
		s, u, ok := Fenceposts(dep(c.replicas, c.strategy))
		if !ok || s != c.surge || u != c.unavail {
			t.Errorf("%s %s: %d %d %v", c.replicas, c.strategy, s, u, ok)
		}
	}
	one := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: shop}\nspec:\n  replicas: 1\n  strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: \"25%\"}}\n  template:\n    spec:\n      containers: [{name: web, image: \"nginx:1.25.3\"}]\n"
	must(t, eval(t, "PATCH", dURL, one, strings.Replace(one, "1.25.3", "1.999", 1)), "KB125", "resolves to 1 of 1 pod(s)")
}

// Review round 5: resuming a paused Deployment says what it releases.
func TestResumeSaysWhatItReleases(t *testing.T) {
	d := deploy("nginx:1.27", res512, rolling)
	paused := strings.Replace(d, "replicas: 3", "replicas: 3\n  paused: true", 1)
	must(t, eval(t, "PATCH", dURL, paused, d), "KB116", "rolls out whatever was changed in its pod template while it was paused")
}

// The running ReplicaSet on the Deployment's own template (its
// pod-template-hash label aside) is a settled rollout.
func TestRolloutSettled(t *testing.T) {
	d := obj(t, qd(nil))
	rt := copyAny(kobj.Get(d, "spec", "template"))
	rt["metadata"].(map[string]any)["labels"].(map[string]any)["pod-template-hash"] = "abc"
	rs := map[string]any{"spec": map[string]any{"replicas": float64(3), "template": rt}}
	if why := RolloutSettled(d, []map[string]any{rs, {"spec": map[string]any{"replicas": float64(0)}}}, true); why != "" {
		t.Fatal(why)
	}
	if why := RolloutSettled(d, nil, true); why != "" {
		t.Fatal(why)
	}
}

// Review round 7: known-safe query parameters, privileged: false and an
// empty seLinuxOptions (hardened charts) pass; two containers' images in
// one write ask.
func TestQuietRound7(t *testing.T) {
	before := qd(nil)
	wantQuiet(t, "fieldManager", ShapeImageTag, quiet(t, "", "PATCH", qURL+"?fieldManager=kubectl-set&fieldValidation=Strict&pretty=true", before, qd(rep("web:1.4.2", "web:1.4.3"))))
	hard := rep("          resources: {limits: {memory: 512Mi}}", "          resources: {limits: {memory: 512Mi}}\n          securityContext: {privileged: false, seLinuxOptions: {}, allowPrivilegeEscalation: false}")
	wantQuiet(t, "hardened container", ShapeImageTag, quiet(t, "", "PATCH", qURL, qd(hard), qd(chain(hard, rep("web:1.4.2", "web:1.4.3")))))
	sel := rep("          resources: {limits: {memory: 512Mi}}", "          resources: {limits: {memory: 512Mi}}\n          securityContext: {seLinuxOptions: {type: spc_t}}")
	wantAsk(t, "an seLinuxOptions type", quiet(t, "", "PATCH", qURL, qd(sel), qd(chain(sel, rep("web:1.4.2", "web:1.4.3")))), "seLinuxOptions")
	two := rep("        - name: web\n", "        - name: side\n          image: \"registry.example.com/shop/side:1.0.0\"\n        - name: web\n")
	wantAsk(t, "two images", quiet(t, "", "PATCH", qURL, qd(two), qd(chain(two, rep("web:1.4.2", "web:1.4.3"), rep("side:1.0.0", "side:1.0.1")))), "2 containers")
}
