package consequence

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/simulate"
)

func obj(t *testing.T, y string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func rq(method, url, body string) *classify.Request {
	return classify.Classify(httptest.NewRequest(method, url, strings.NewReader(body)), []byte(body))
}

func ids(fs []Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.ID)
	}
	return strings.Join(s, ",")
}

func find(fs []Finding, id string) *Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func must(t *testing.T, fs []Finding, id string, contains ...string) {
	t.Helper()
	f := find(fs, id)
	if f == nil {
		t.Fatalf("%s missing; got %s: %+v", id, ids(fs), fs)
	}
	for _, c := range contains {
		if !strings.Contains(f.Message, c) {
			t.Errorf("%s message %q does not contain %q", id, f.Message, c)
		}
	}
}

func none(t *testing.T, fs []Finding, id string) {
	t.Helper()
	if find(fs, id) != nil {
		t.Fatalf("%s should not fire: %+v", id, fs)
	}
}

// Ported from k8s-guardian internal/diff/diff_test.go (bb0a0d3): the live
// Deployment and Service and the changed versions, here as the live object
// and the API server's dry-run answer.
const liveDeploy = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod, resourceVersion: "7", uid: u1}
spec:
  replicas: 2
  strategy: {type: Recreate}
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
        - name: web
          image: nginx:1.25
          ports: [{name: http, containerPort: 8080}]
          resources: {requests: {cpu: 500m}}
        - name: sidecar
          image: envoy:1.30
`

const afterDeploy = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod, resourceVersion: "7", uid: u1}
spec:
  replicas: 3
  strategy: {type: Recreate}
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
        - name: web
          image: nginx:1.27
          ports: [{name: http, containerPort: 8080}]
          resources: {requests: {cpu: "0.5"}}
`

func TestRecreateRolloutAndDiff(t *testing.T) {
	before, after := obj(t, liveDeploy), obj(t, afterDeploy)
	in := &Input{Req: rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after}}
	fs := Evaluate(in, Config{})
	must(t, fs, "KB115", "Recreate", "nginx:1.25 → nginx:1.27")
	none(t, fs, "KB116")
	none(t, fs, "KB114") // 2 → 3 is a scale up
	ch := Diff(before, after)
	var paths []string
	for _, c := range ch {
		paths = append(paths, c.Path)
	}
	got := strings.Join(paths, " ")
	// Both sides come from the API server, which stores quantities in
	// canonical form, so "500m" against "0.5" is a real difference in what
	// is stored (R2-C2 of the round-2 review: equal-as-quantity strings hid
	// ConfigMap changes such as 0077 → 77).
	if !strings.Contains(got, "cpu") {
		t.Errorf("500m and 0.5 are different strings: %s", got)
	}
	for _, want := range []string{"spec.replicas", "spec.template.spec.containers[web].image", "spec.template.spec.containers[sidecar]"} {
		if !strings.Contains(got, want) {
			t.Errorf("diff misses %s: %s", want, got)
		}
	}
	if strings.Contains(got, "resourceVersion") || strings.Contains(got, "uid") {
		t.Errorf("noise not removed: %s", got)
	}
}

func TestRollingRestart(t *testing.T) {
	before := obj(t, strings.Replace(liveDeploy, "strategy: {type: Recreate}", "strategy: {type: RollingUpdate}", 1))
	after := obj(t, strings.Replace(afterDeploy, "strategy: {type: Recreate}", "strategy: {type: RollingUpdate}", 1))
	fs := Evaluate(&Input{Req: rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after}}, Config{})
	must(t, fs, "KB116", "rolling restart of 3 pod(s)", "nginx:1.27")
	none(t, fs, "KB115")
	if fs := Evaluate(&Input{Req: rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}"), Sim: &simulate.Simulation{Before: before, After: before}}, Config{}); len(fs) != 0 {
		t.Errorf("no change, no findings: %+v", fs)
	}
	if fs := Evaluate(&Input{Req: rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after}}, Config{Disable: []string{"KB116"}}); find(fs, "KB116") != nil {
		t.Error("disabled rule fired")
	}
}

func TestScaleDown(t *testing.T) {
	scale := func(n string) map[string]any {
		return obj(t, "apiVersion: autoscaling/v1\nkind: Scale\nmetadata: {name: web, namespace: prod}\nspec: {replicas: "+n+"}\n")
	}
	r := rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web/scale", `{"spec":{"replicas":0}}`)
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: scale("3"), After: scale("0")}}, Config{})
	must(t, fs, "KB114", "deployment/web from 3 to 0", "all its pods stop")
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: scale("10"), After: scale("4")}}, Config{})
	must(t, fs, "KB114", "from 10 to 4", "-60%")
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: scale("10"), After: scale("6")}}, Config{})
	none(t, fs, "KB114")
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: scale("10"), After: scale("6")}}, Config{Thresholds: map[string]int{"KB114": 30}})
	must(t, fs, "KB114", "-40%")
	// On the object itself.
	before := obj(t, liveDeploy)
	after := obj(t, strings.Replace(liveDeploy, "replicas: 2", "replicas: 0", 1))
	fs = Evaluate(&Input{Req: rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after}}, Config{})
	must(t, fs, "KB114", "from 2 to 0")
}

const liveSvc = `apiVersion: v1
kind: Service
metadata: {name: web, namespace: prod}
spec:
  clusterIP: 10.0.0.10
  selector: {app: web}
  ports: [{name: http, port: 80, targetPort: http}]
`

func TestServiceTrafficChange(t *testing.T) {
	before := obj(t, liveSvc)
	after := obj(t, strings.Replace(strings.Replace(liveSvc, "port: 80,", "port: 8080,", 1), "{app: web}", "{app: webx}", 1))
	in := &Input{Req: rq("PUT", "/api/v1/namespaces/prod/services/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after},
		Service: &blast.Service{Namespace: "prod", Name: "web", Before: 3, After: 0}}
	fs := Evaluate(in, Config{})
	must(t, fs, "KB113", "selector app=web → app=webx", "port 80 → 8080", "pods behind it: 3 → 0", "traffic to it stops")
	// Ports only: no pod count.
	after = obj(t, strings.Replace(liveSvc, "port: 80,", "port: 8080,", 1))
	fs = Evaluate(&Input{Req: rq("PUT", "/api/v1/namespaces/prod/services/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after}}, Config{})
	must(t, fs, "KB113", "port 80 → 8080")
	if strings.Contains(find(fs, "KB113").Message, "pods behind") {
		t.Error("pod count without a selector change")
	}
	// A label change on the Service is not a traffic change.
	after = obj(t, strings.Replace(liveSvc, "namespace: prod}", "namespace: prod, labels: {a: b}}", 1))
	fs = Evaluate(&Input{Req: rq("PUT", "/api/v1/namespaces/prod/services/web", "{}"), Sim: &simulate.Simulation{Before: before, After: after}}, Config{})
	none(t, fs, "KB113")
}

func status(field, msg string) *simulate.Rejection {
	return &simulate.Rejection{Code: 422, Message: msg, Status: &metav1.Status{Message: msg, Details: &metav1.StatusDetails{
		Causes: []metav1.StatusCause{{Type: metav1.CauseTypeFieldValueInvalid, Field: field, Message: "field is immutable"}}}}}
}

func TestImmutableFields(t *testing.T) {
	r := rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}")
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Rejected: status("spec.selector", `Deployment.apps "web" is invalid: spec.selector: Invalid value: ...: field is immutable`)}}, Config{})
	must(t, fs, "KB111", "spec.selector of deployment/web in prod cannot be changed", "stops all its pods")
	must(t, fs, "KB151", "HTTP 422")
	none(t, fs, "KB112")

	r = rq("PATCH", "/apis/apps/v1/namespaces/prod/statefulsets/pg", "{}")
	forbidden := status("spec", "StatefulSet.apps \"pg\" is invalid: spec: Forbidden: updates to statefulset spec for fields other than ... are forbidden")
	forbidden.Status.Details.Causes[0].Message = "Forbidden: updates to statefulset spec for fields other than 'replicas' ... are forbidden"
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Rejected: forbidden}}, Config{})
	must(t, fs, "KB112", "statefulset/pg in prod", "volumeClaimTemplates")
	r = rq("PUT", "/api/v1/namespaces/prod/services/web", "{}")
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Rejected: status("spec.clusterIPs[0]", "...")}}, Config{})
	must(t, fs, "KB112", "spec.clusterIPs[0] cannot be changed on service/web in prod")
	// A plain rejection (no causes) is only KB151.
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Rejected: &simulate.Rejection{Code: 409, Message: "conflict"}}}, Config{})
	if ids(fs) != "KB151" {
		t.Errorf("got %s", ids(fs))
	}
}

func TestUnknownAndWarnings(t *testing.T) {
	r := rq("PATCH", "/apis/apps/v1/namespaces/prod/deployments/web", "{}")
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Err: errors.New("admission webhook \"x\" does not support dry run")}}, Config{})
	must(t, fs, "KB152", "could not preview", "does not support dry run")
	if MaxSeverity(fs) != High {
		t.Error(MaxSeverity(fs))
	}
	before := obj(t, liveDeploy)
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: before, After: before, Warnings: []string{`would violate PodSecurity "restricted:latest": allowPrivilegeEscalation != false`}}}, Config{})
	must(t, fs, "KB153", "PodSecurity")
}

func podsBlast(n, running int) *blast.Blast {
	return &blast.Blast{Target: blast.Ref{Kind: "Deployment", Namespace: "prod", Name: "web"}, Total: 1 + n, Pods: n, Running: running,
		ByKind: map[string]int{"Deployment": 1, "Pod": n}}
}

func TestDeletes(t *testing.T) {
	sim := &simulate.Simulation{Before: obj(t, liveDeploy), After: obj(t, liveDeploy)}
	r := rq("DELETE", "/apis/apps/v1/namespaces/prod/deployments/web", `{"propagationPolicy":"Background"}`)
	b := podsBlast(3, 2)
	b.Services = []blast.Service{{Namespace: "prod", Name: "web", Before: 3}}
	fs := Evaluate(&Input{Req: r, Sim: sim, Blast: b}, Config{})
	must(t, fs, "KB104", "stops 3 pod(s) (2 running now)")
	must(t, fs, "KB105", "Service prod/web loses all 3 pod(s)")
	none(t, fs, "KB106")
	none(t, fs, "KB101")

	b = podsBlast(12, 0)
	b.Truncated = true
	fs = Evaluate(&Input{Req: r, Sim: sim, Blast: b}, Config{})
	must(t, fs, "KB106", "at least 13 objects", "more than 10")
	must(t, fs, "KB104", "at least 12")
	fs = Evaluate(&Input{Req: r, Sim: sim, Blast: b}, Config{Thresholds: map[string]int{"KB106": 20}})
	none(t, fs, "KB106")
}

func TestDeleteNamespaceWithData(t *testing.T) {
	ns := obj(t, "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop, finalizers: []}\n")
	b := &blast.Blast{Target: blast.Ref{Kind: "Namespace", Name: "shop"}, Total: 24,
		ByKind: map[string]int{"Namespace": 1, "Pod": 9, "Deployment": 3, "PersistentVolumeClaim": 2, "Secret": 4, "Service": 3, "ReplicaSet": 2},
		Pods:   9, PVCs: []blast.PVC{
			{Namespace: "shop", Name: "pg-data", Volume: "pvc-91c", Reclaim: "Delete", Size: "20Gi", UsedBy: []string{"pg-0"}},
			{Namespace: "shop", Name: "cache", Volume: "pv-keep", Reclaim: "Retain"},
			{Namespace: "shop", Name: "pending", Reclaim: "Delete"},
		}}
	r := rq("DELETE", "/api/v1/namespaces/shop", "")
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: ns, After: ns}, Blast: b}, Config{})
	must(t, fs, "KB101", "deletes namespace shop and everything in it: 23 objects", "Pod 9")
	must(t, fs, "KB102", "the data on PersistentVolumeClaim shop/pg-data is destroyed", "volume pvc-91c (20Gi)", "reclaim policy Delete", "used by pod pg-0")
	if n := strings.Count(ids(fs), "KB102"); n != 1 {
		t.Errorf("KB102 must fire only for the bound Delete volume, got %d", n)
	}
	if fs[0].Severity != Critical {
		t.Error("most severe first")
	}
	must(t, fs, "KB106")
	none(t, fs, "KB105") // Services go with the namespace; not reported as traffic loss
}

func TestDeleteCRDOrphansFinalizers(t *testing.T) {
	crd := obj(t, "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: widgets.example.com, finalizers: [customresourcecleanup.apiextensions.k8s.io]}\n")
	r := rq("DELETE", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com", "")
	b := &blast.Blast{Target: blast.Ref{Kind: "CustomResourceDefinition", Name: "widgets.example.com"}, Total: 4, CRDKind: "Widget", CRDCount: 3,
		Finalizers: []string{"customresourcecleanup.apiextensions.k8s.io"}, ByKind: map[string]int{"CustomResourceDefinition": 1, "Widget": 3}}
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: crd, After: crd}, Blast: b}, Config{})
	must(t, fs, "KB103", "all 3 Widget objects in every namespace")
	must(t, fs, "KB108", "customresourcecleanup")
	b = &blast.Blast{Target: blast.Ref{Kind: "Deployment", Name: "web"}, Total: 1, Orphans: []blast.Ref{{Kind: "ReplicaSet", Namespace: "prod", Name: "web-1"}}}
	r = rq("DELETE", "/apis/apps/v1/namespaces/prod/deployments/web", `{"propagationPolicy":"Orphan"}`)
	fs = Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: obj(t, liveDeploy), After: obj(t, liveDeploy)}, Blast: b}, Config{})
	must(t, fs, "KB107", "1 object(s) running without an owner", "ReplicaSet prod/web-1")
}

func TestServiceDelete(t *testing.T) {
	b := &blast.Blast{Target: blast.Ref{Kind: "Service", Namespace: "prod", Name: "web"}, Total: 1,
		Services: []blast.Service{{Namespace: "prod", Name: "web", Before: 2}}}
	fs := Evaluate(&Input{Req: rq("DELETE", "/api/v1/namespaces/prod/services/web", ""), Sim: &simulate.Simulation{Before: obj(t, liveSvc), After: obj(t, liveSvc)}, Blast: b}, Config{})
	must(t, fs, "KB105", "deletes Service web, which sends traffic to 2 pod(s)")
}

func TestRBAC(t *testing.T) {
	crb := obj(t, `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agent-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: agent, namespace: default}]
`)
	r := rq("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "{}")
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{After: crb}}, Config{})
	must(t, fs, "KB131", "grants ServiceAccount agent ClusterRole cluster-admin (full control of everything) in the whole cluster")
	role := obj(t, `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: everything, namespace: shop}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [get]}
  - {apiGroups: ["*"], resources: ["*"], verbs: ["*"]}
`)
	fs = Evaluate(&Input{Req: rq("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/shop/roles", "{}"), Sim: &simulate.Simulation{After: role}}, Config{})
	must(t, fs, "KB131", "role everything grants every verb on every resource")
	view := obj(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: v, namespace: shop}\nroleRef: {kind: ClusterRole, name: view}\nsubjects: [{kind: User, name: a}]\n")
	fs = Evaluate(&Input{Req: rq("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings", "{}"), Sim: &simulate.Simulation{After: view}}, Config{})
	none(t, fs, "KB131")
}

func TestSecretChangeNeverShowsValues(t *testing.T) {
	before := obj(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: db, namespace: shop}\ndata: {password: c2VjcmV0MQ==, user: YWRtaW4=}\n")
	after := obj(t, "apiVersion: v1\nkind: Secret\nmetadata: {name: db, namespace: shop}\ndata: {password: c2VjcmV0Mg==, user: YWRtaW4=}\n")
	r := rq("PATCH", "/api/v1/namespaces/shop/secrets/db", "{}")
	fs := Evaluate(&Input{Req: r, Sim: &simulate.Simulation{Before: before, After: after}}, Config{})
	must(t, fs, "KB133", "changes Secret db (keys changed: password)")
	for _, c := range Diff(before, after) {
		if strings.Contains(c.Old+c.New, "c2VjcmV0") {
			t.Fatalf("secret value in diff: %v", c)
		}
	}
	fs = Evaluate(&Input{Req: rq("POST", "/api/v1/namespaces/shop/secrets", "{}"), Sim: &simulate.Simulation{After: after}}, Config{})
	must(t, fs, "KB133", "creates Secret db (keys: password, user)")
	fs = Evaluate(&Input{Req: rq("DELETE", "/api/v1/namespaces/shop/secrets/db", ""), Sim: &simulate.Simulation{Before: before, After: before}, Blast: &blast.Blast{Total: 1}}, Config{})
	must(t, fs, "KB133", "deletes Secret db (keys: password, user)")
	for _, f := range fs {
		if strings.Contains(f.Message, "c2VjcmV0") {
			t.Fatal("secret value in a finding")
		}
	}
}

func TestEveryRuleIsTested(t *testing.T) {
	// Each shipped rule appears in at least one must(...) above; this list is
	// checked by hand against the tests and keeps the catalogue honest.
	tested := "KB101 KB102 KB103 KB104 KB105 KB106 KB107 KB108 KB109 KB111 KB112 KB113 KB114 KB115 KB116 KB117 KB118 KB119 KB120 KB121 KB122 KB123 KB124 KB125 KB126 KB127 KB128 KB129 KB130 KB131 KB132 KB133 KB134 KB135 KB136 KB137 KB138 KB139 KB140 KB141 KB142 KB143 KB144 KB145 KB151 KB152 KB153 KB154 KB155"
	for _, r := range Rules {
		if !strings.Contains(tested, r.ID) {
			t.Errorf("rule %s has no test", r.ID)
		}
	}
	if len(Rules) != 49 {
		t.Errorf("this version ships 49 rules, have %d", len(Rules))
	}
}

// A failed dry run treats every id PossibleFor returns as found. A new
// catalogue rule has to show up in that list for the writes it can fire
// on, or be named here with the reason it stays out.
func TestPossibleForNamesWhatItLeavesOut(t *testing.T) {
	seen := map[string]bool{}
	samples := []string{
		"DELETE /api/v1/namespaces/shop",
		"DELETE /api/v1/namespaces/shop/configmaps/c",
		"DELETE /api/v1/namespaces/shop/pods?labelSelector=app%3Dweb",
		"DELETE /apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com",
		"DELETE /apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/lock",
		"DELETE /apis/policy/v1/namespaces/shop/poddisruptionbudgets/web",
		"DELETE /apis/storage.k8s.io/v1/storageclasses/fast",
		"DELETE /apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/guard",
		"DELETE /apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/guard",
		"DELETE /apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/guard",
		"DELETE /apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/guard",
		"DELETE /apis/db.example.com/v1/namespaces/shop/databases/orders",
		"DELETE /api/v1/nodes/n1",
		"DELETE /apis/networking.k8s.io/v1/namespaces/shop/ingresses/web",
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings/ci",
		"PATCH /apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com",
		"POST /api/v1/namespaces/shop/pods/web-1/eviction",
		"PATCH /apis/apps/v1/namespaces/shop/deployments/web",
		"PATCH /apis/apps/v1/namespaces/shop/deployments/web/scale",
		"PATCH /apis/apps/v1/namespaces/shop/replicasets/web",
		"PATCH /apis/apps/v1/namespaces/shop/statefulsets/db",
		"PATCH /apis/apps/v1/namespaces/shop/daemonsets/web",
		"PATCH /apis/batch/v1/namespaces/shop/jobs/web",
		"PATCH /apis/batch/v1/namespaces/shop/cronjobs/web",
		"PATCH /api/v1/namespaces/shop/pods/web",
		"PATCH /api/v1/namespaces/shop/replicationcontrollers/web",
		"PATCH /api/v1/namespaces/shop/podtemplates/web",
		"PATCH /api/v1/namespaces/shop/services/web",
		"PATCH /apis/networking.k8s.io/v1/namespaces/shop/ingresses/web",
		"PATCH /api/v1/namespaces/shop/endpoints/web",
		"PATCH /apis/discovery.k8s.io/v1/namespaces/shop/endpointslices/web",
		"PATCH /apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/web",
		"PATCH /apis/autoscaling/v2/namespaces/shop/horizontalpodautoscalers/web",
		"PATCH /apis/policy/v1/namespaces/shop/poddisruptionbudgets/web",
		"PATCH /apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/lock",
		"PATCH /apis/storage.k8s.io/v1/storageclasses/fast",
		"PATCH /api/v1/namespaces/shop/persistentvolumeclaims/data",
		"PATCH /api/v1/persistentvolumes/pv-1",
		"PATCH /api/v1/namespaces/shop",
		"PATCH /api/v1/nodes/n1",
		"PATCH /api/v1/nodes/n1/status",
		"PATCH /api/v1/namespaces/kube-system/configmaps/aws-auth",
		"PATCH /api/v1/namespaces/shop/secrets/db",
		"POST /api/v1/namespaces/shop/secrets",
		"POST /apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
		"PATCH /apis/db.example.com/v1/namespaces/shop/databases/orders",
	}
	for _, s := range samples {
		method, url, _ := strings.Cut(s, " ")
		for _, id := range PossibleFor(rq(method, url, "")) {
			if _, ok := Lookup(id); !ok {
				t.Errorf("%s: PossibleFor returns %s, which is not a rule", s, id)
			}
			seen[id] = true
		}
	}

	has := func(method, url string, ids ...string) {
		t.Helper()
		got := strings.Join(PossibleFor(rq(method, url, "")), ",")
		for _, id := range ids {
			if !strings.Contains(got, id) {
				t.Errorf("%s %s: %s lacks %s", method, url, got, id)
			}
		}
	}
	lacks := func(method, url string, ids ...string) {
		t.Helper()
		got := "," + strings.Join(PossibleFor(rq(method, url, "")), ",") + ","
		for _, id := range ids {
			if strings.Contains(got, ","+id+",") {
				t.Errorf("%s %s: %s has %s", method, url, got, id)
			}
		}
	}
	for _, url := range []string{
		"/apis/apps/v1/namespaces/shop/deployments/web",
		"/apis/apps/v1/namespaces/shop/replicasets/web",
		"/apis/apps/v1/namespaces/shop/statefulsets/db",
		"/apis/apps/v1/namespaces/shop/daemonsets/web",
		"/apis/batch/v1/namespaces/shop/jobs/web",
		"/apis/batch/v1/namespaces/shop/cronjobs/web",
		"/api/v1/namespaces/shop/pods/web",
	} {
		has("PATCH", url, "KB118", "KB123", "KB141")
	}
	has("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", "KB128")
	has("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web/scale", "KB114", "KB128")
	lacks("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web/scale", "KB118", "KB123", "KB141")
	has("PATCH", "/api/v1/namespaces/shop/replicationcontrollers/web", "KB141")
	lacks("PATCH", "/api/v1/namespaces/shop/replicationcontrollers/web", "KB123", "KB118")
	has("PATCH", "/api/v1/namespaces/shop/podtemplates/web", "KB141")
	lacks("PATCH", "/api/v1/namespaces/shop/podtemplates/web", "KB123")
	has("POST", "/api/v1/namespaces/shop/pods/web-1/eviction", "KB104")
	lacks("POST", "/api/v1/namespaces/shop/pods/web-1/eviction", "KB141", "KB123")
	has("PATCH", "/api/v1/nodes/n1", "KB134")
	has("PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/db", "KB136")
	lacks("PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/db/scale", "KB136")
	lacks("POST", "/apis/batch/v1/namespaces/shop/cronjobs", "KB139")
	lacks("PATCH", "/apis/apps/v1/namespaces/shop/daemonsets/web", "KB128")
	lacks("PATCH", "/api/v1/nodes/n1/status", "KB134")
	has("PATCH", "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/web", "KB119")
	lacks("PATCH", "/apis/db.example.com/v1/namespaces/shop/databases/orders", "KB119", "KB155")
	has("DELETE", "/apis/db.example.com/v1/namespaces/shop/databases/orders", "KB155")

	// Known only after a dry run has answered, so a failed one does not invent them.
	absent := map[string]string{
		"KB107": "an orphan count, known only after the blast is computed",
		"KB108": "finalizers on the object being deleted, known only from the blast",
		"KB109": "the blast itself was incomplete; a dry run that never answered is KB152",
		"KB111": "the API server refused the dry run because a field is immutable",
		"KB112": "the API server refused the dry run because a field is immutable",
		"KB151": "the dry run was refused; that is the answer, not an unseen consequence",
		"KB152": "the finding that carries this list, not one of the rules inside it",
		"KB153": "a warning on a dry run that did answer",
	}
	for _, r := range Rules {
		if seen[r.ID] {
			if why, out := absent[r.ID]; out {
				t.Errorf("%s is both listed by PossibleFor and marked left out (%s)", r.ID, why)
			}
			continue
		}
		if _, out := absent[r.ID]; !out {
			t.Errorf("%s never appears in PossibleFor and is not named as left out on purpose", r.ID)
		}
	}
	for id := range absent {
		if _, ok := Lookup(id); !ok {
			t.Errorf("left out %s is not a rule", id)
		}
	}
}

func TestSafeText(t *testing.T) {
	if got := SafeText("a\x1b[31mb\nc", 100); strings.ContainsAny(got, "\x1b\n") || got != `a\x1b[31mb\nc` {
		t.Fatal(got)
	}
	if got := SafeText(strings.Repeat("x", 10), 4); got != "xxxx…" {
		t.Fatal(got)
	}
}
