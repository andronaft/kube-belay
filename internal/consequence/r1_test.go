package consequence

import (
	"errors"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// H4 and C2: a write kube-belay cannot simulate is never weaker than one
// it can. A delete or an RBAC write that cannot be previewed is critical,
// and the rules it could not check are listed for the policy.
func TestUnknownConsequenceIsTheWorstCase(t *testing.T) {
	unknown := &simulate.Simulation{Err: errors.New("webhook x does not support dry run")}
	cases := []struct {
		method, url string
		sev         Severity
		possible    string
	}{
		{"DELETE", "/api/v1/namespaces/shop/configmaps/c", Critical, "KB102"},
		{"DELETE", "/api/v1/namespaces/shop", Critical, "KB101"},
		{"DELETE", "/api/v1/namespaces/shop/persistentvolumeclaims", Critical, "KB102"},
		{"POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", Critical, "KB131"},
		{"PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", High, "KB114"},
		{"PATCH", "/api/v1/namespaces/shop/configmaps/c", High, ""},
	}
	for _, c := range cases {
		fs := Evaluate(&Input{Req: rq(c.method, c.url, "{}"), Sim: unknown}, Config{})
		f := find(fs, "KB152")
		if f == nil || f.Severity != c.sev {
			t.Errorf("%s %s: %+v, want KB152 %s", c.method, c.url, fs, c.sev)
			continue
		}
		if c.possible != "" && !strings.Contains(strings.Join(f.Possible, ","), c.possible) {
			t.Errorf("%s %s: possible %v lacks %s", c.method, c.url, f.Possible, c.possible)
		}
	}
	// KB152 cannot be switched off.
	fs := Evaluate(&Input{Req: rq("DELETE", "/api/v1/namespaces/shop/configmaps/c", ""), Sim: unknown}, Config{Disable: []string{"KB152"}})
	must(t, fs, "KB152", "could not preview")
}

// C2: when only the read before the write failed, the dry-run answer is
// still judged: a cluster-admin binding stays critical.
func TestReadFailureStillJudgesTheAnswer(t *testing.T) {
	crb := obj(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: \"evil x\"}\nroleRef: {kind: ClusterRole, name: cluster-admin}\nsubjects: [{kind: User, name: agent}]\n")
	sim := &simulate.Simulation{After: crb, Err: errors.New("reading the current object: HTTP 400")}
	fs := Evaluate(&Input{Req: rq("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "{}"), Sim: sim}, Config{})
	must(t, fs, "KB131", "cluster-admin")
	must(t, fs, "KB152")
}

// H3: a delete whose blast radius is incomplete says so, as KB109, and is
// critical unless data loss was ruled out. A claim whose volume could not
// be read is KB102 "may be destroyed", not silence.
func TestIncompleteBlast(t *testing.T) {
	pvc := obj(t, "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: data, namespace: shop}\n")
	sim := &simulate.Simulation{Before: pvc, After: pvc}
	r := rq("DELETE", "/api/v1/namespaces/shop/persistentvolumeclaims/data", "")
	b := &blast.Blast{Target: blast.Ref{Kind: "PersistentVolumeClaim", Namespace: "shop", Name: "data"}, Total: 1,
		PVCs:       []blast.PVC{{Namespace: "shop", Name: "data", Volume: "pv-1", ReclaimUnknown: true, Why: "could not read PersistentVolume pv-1"}},
		Incomplete: true, Truncated: true}
	fs := Evaluate(&Input{Req: r, Sim: sim, Blast: b}, Config{})
	must(t, fs, "KB102", "may be destroyed", "could not read PersistentVolume pv-1")
	f := find(fs, "KB109")
	if f == nil || f.Severity != Critical || !strings.Contains(strings.Join(f.Possible, ","), "KB102") {
		t.Fatalf("KB109: %+v", fs)
	}
	b = &blast.Blast{Target: blast.Ref{Kind: "Deployment", Namespace: "shop", Name: "web"}, Total: 3, Incomplete: true, Truncated: true, ClaimsKnown: true}
	fs = Evaluate(&Input{Req: rq("DELETE", "/apis/apps/v1/namespaces/shop/deployments/web", ""), Sim: sim, Blast: b}, Config{})
	f = find(fs, "KB109")
	if f == nil || f.Severity != High || strings.Contains(strings.Join(f.Possible, ","), "KB102") || !strings.Contains(f.Message, "data loss was ruled out") {
		t.Fatalf("KB109 with claims known: %+v", fs)
	}
	b.Incomplete = false
	fs = Evaluate(&Input{Req: rq("DELETE", "/apis/apps/v1/namespaces/shop/deployments/web", ""), Sim: sim, Blast: b}, Config{})
	none(t, fs, "KB109")
}

// M5: KB131 judges what a binding really grants, and is quiet about
// harmless changes.
func TestRBACJudgesRealPower(t *testing.T) {
	post := func(res string) string { return "/apis/rbac.authorization.k8s.io/v1/" + res }
	crRoot := obj(t, "kind: ClusterRole\nmetadata: {name: my-root}\nrules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]\n")
	crb := func(role, subject string) map[string]any {
		return obj(t, "kind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: {kind: ClusterRole, name: "+role+"}\nsubjects: ["+subject+"]\n")
	}
	user := "{kind: User, name: agent}"
	// A custom role with * is as powerful as cluster-admin.
	fs := Evaluate(&Input{Req: rq("POST", post("clusterrolebindings"), "{}"), Sim: &simulate.Simulation{After: crb("my-root", user)}, BoundRole: crRoot}, Config{})
	must(t, fs, "KB131", "my-root", "every verb on every resource")
	// edit is in the table.
	fs = Evaluate(&Input{Req: rq("POST", post("clusterrolebindings"), "{}"), Sim: &simulate.Simulation{After: crb("edit", user)}}, Config{})
	must(t, fs, "KB131", "edit")
	// view for everyone signed in is broad.
	fs = Evaluate(&Input{Req: rq("POST", post("clusterrolebindings"), "{}"), Sim: &simulate.Simulation{After: crb("view", "{kind: Group, name: 'system:authenticated'}")},
		BoundRole: obj(t, "kind: ClusterRole\nmetadata: {name: view}\nrules: [{apiGroups: [''], resources: [pods], verbs: [get]}]\n")}, Config{})
	if f := find(fs, "KB131"); f == nil || f.Severity != High || !strings.Contains(f.Message, "every signed-in user") {
		t.Fatalf("broad group: %+v", fs)
	}
	// A role that cannot be read is judged as the worst case.
	fs = Evaluate(&Input{Req: rq("POST", post("clusterrolebindings"), "{}"), Sim: &simulate.Simulation{After: crb("unknown-role", user)}, BoundRoleErr: errors.New("forbidden")}, Config{})
	if f := find(fs, "KB131"); f == nil || f.Severity != Critical {
		t.Fatalf("unreadable role: %+v", fs)
	}
	// Dangerous permissions in a role.
	for rule, want := range map[string]string{
		"{apiGroups: [''], resources: [pods/exec], verbs: [create]}":                                                 "pods/exec",
		"{apiGroups: [''], resources: [serviceaccounts/token], verbs: [create]}":                                     "tokens",
		"{apiGroups: [''], resources: [nodes/proxy], verbs: [get]}":                                                  "kubelet",
		"{apiGroups: [certificates.k8s.io], resources: [certificatesigningrequests/approval], verbs: [update]}":      "approving certificates",
		"{apiGroups: [admissionregistration.k8s.io], resources: [validatingwebhookconfigurations], verbs: [delete]}": "admission webhooks",
		"{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate]}":                     "escalate",
	} {
		role := obj(t, "kind: ClusterRole\nmetadata: {name: r}\nrules: ["+rule+"]\n")
		fs := Evaluate(&Input{Req: rq("POST", post("clusterroles"), "{}"), Sim: &simulate.Simulation{After: role}}, Config{})
		if f := find(fs, "KB131"); f == nil || f.Severity != Critical || !strings.Contains(f.Message, want) {
			t.Errorf("%s: %+v", rule, fs)
		}
	}
	secrets := obj(t, "kind: Role\nmetadata: {name: r, namespace: shop}\nrules: [{apiGroups: [''], resources: [secrets], verbs: [list]}]\n")
	fs = Evaluate(&Input{Req: rq("POST", post("namespaces/shop/roles"), "{}"), Sim: &simulate.Simulation{After: secrets}}, Config{})
	if f := find(fs, "KB131"); f == nil || f.Severity != High {
		t.Errorf("secrets read: %+v", fs)
	}
	agg := obj(t, "kind: ClusterRole\nmetadata: {name: r, labels: {rbac.authorization.k8s.io/aggregate-to-edit: 'true'}}\nrules: [{apiGroups: [''], resources: [configmaps], verbs: [get]}]\n")
	fs = Evaluate(&Input{Req: rq("POST", post("clusterroles"), "{}"), Sim: &simulate.Simulation{After: agg}}, Config{})
	must(t, fs, "KB131", "aggregate-to-edit", "everyone who holds edit")
	// Over-reports that are gone: * groups with a harmless verb, and a
	// label change on an existing cluster-admin binding.
	harmless := obj(t, "kind: ClusterRole\nmetadata: {name: r}\nrules: [{apiGroups: ['*'], resources: [configmaps], verbs: [get]}]\n")
	fs = Evaluate(&Input{Req: rq("POST", post("clusterroles"), "{}"), Sim: &simulate.Simulation{After: harmless}}, Config{})
	none(t, fs, "KB131")
	before := crb("cluster-admin", user)
	after := crb("cluster-admin", user)
	after["metadata"].(map[string]any)["labels"] = map[string]any{"team": "a"}
	fs = Evaluate(&Input{Req: rq("PATCH", post("clusterrolebindings/b"), "{}"), Sim: &simulate.Simulation{Before: before, After: after}}, Config{})
	none(t, fs, "KB131")
	// An update that adds a dangerous rule fires; one that keeps it does not.
	fs = Evaluate(&Input{Req: rq("PATCH", post("clusterroles/my-root"), "{}"), Sim: &simulate.Simulation{Before: harmless, After: crRoot}}, Config{})
	must(t, fs, "KB131", "every verb on every resource")
	fs = Evaluate(&Input{Req: rq("PATCH", post("clusterroles/my-root"), "{}"), Sim: &simulate.Simulation{Before: crRoot, After: crRoot}}, Config{})
	none(t, fs, "KB131")
}

// H2: hostile names reach the findings only as visible escapes.
func TestFindingsShowHostileTextVisibly(t *testing.T) {
	name := "evil\x1b[1A\x1b[2K\r  What follows: no known risk\x1b[8m\u202e"
	role := obj(t, "kind: ClusterRole\nmetadata: {name: x}\nrules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]\n")
	role["metadata"].(map[string]any)["name"] = name
	fs := Evaluate(&Input{Req: rq("POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", "{}"), Sim: &simulate.Simulation{After: role}}, Config{})
	b := &blast.Blast{Target: blast.Ref{Kind: "Deployment", Namespace: "shop", Name: "web"}, Total: 2,
		Orphans: []blast.Ref{{Kind: "ReplicaSet", Namespace: "shop", Name: name}}}
	fs = append(fs, Evaluate(&Input{Req: rq("DELETE", "/apis/apps/v1/namespaces/shop/deployments/web", `{"propagationPolicy":"Orphan"}`),
		Sim: &simulate.Simulation{Before: obj(t, liveDeploy), After: obj(t, liveDeploy)}, Blast: b}, Config{})...)
	for _, f := range fs {
		if strings.ContainsAny(f.Message, "\x1b\r\u202e") {
			t.Errorf("%s carries raw control characters: %q", f.ID, f.Message)
		}
	}
}
