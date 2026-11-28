package consequence

// Round-2 review (28.11.2026): KB131 gaps left after the round-1 fix
// (R2-M3), and the privileged-pod rule KB141 that "yes to the rest" relied
// on but was not shipped (R2-H1). The KB131 cases failed on 5b49737.

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/simulate"
)

func TestR2RBACGaps(t *testing.T) {
	post := "/apis/rbac.authorization.k8s.io/v1/clusterroles"
	for name, c := range map[string]struct{ rule, sev, msg string }{
		"get/list/watch on every resource":  {"{apiGroups: ['*'], resources: ['*'], verbs: [get, list, watch]}", "critical", "nodes/proxy"},
		"create pods":                       {"{apiGroups: [''], resources: [pods], verbs: [create]}", "high", "creating or changing pods"},
		"patch pods/ephemeralcontainers":    {"{apiGroups: [''], resources: [pods/ephemeralcontainers], verbs: [patch]}", "critical", "ephemeralcontainers"},
		"create/patch daemonsets":           {"{apiGroups: [apps], resources: [daemonsets], verbs: [create, patch]}", "high", "workloads"},
		"patch nodes":                       {"{apiGroups: [''], resources: [nodes], verbs: [patch]}", "high", "changing nodes"},
		"get pods/exec (WebSocket, < 1.31)": {"{apiGroups: [''], resources: [pods/exec], verbs: [get]}", "critical", "pods/exec"},
	} {
		role := obj(t, "kind: ClusterRole\nmetadata: {name: r}\nrules: ["+c.rule+"]\n")
		fs := Evaluate(&Input{Req: rq("POST", post, "{}"), Sim: &simulate.Simulation{After: role}}, Config{})
		f := find(fs, "KB131")
		if f == nil {
			t.Errorf("KB131 silent for a ClusterRole with %s", name)
			continue
		}
		if string(f.Severity) != c.sev || !strings.Contains(f.Message, c.msg) {
			t.Errorf("%s: %s %q, want %s with %q", name, f.Severity, f.Message, c.sev, c.msg)
		}
	}
}

func TestR2PrivilegedPod(t *testing.T) {
	cases := map[string]struct {
		url, y string
		want   string // "" for no KB141
	}{
		"privileged pod": {"/api/v1/namespaces/kube-system/pods", "kind: Pod\nmetadata: {name: p, namespace: kube-system}\nspec:\n  hostPID: true\n  hostNetwork: true\n  containers: [{name: c, image: alpine, securityContext: {privileged: true}}]\n  volumes: [{name: root, hostPath: {path: /}}]\n",
			"hostPID; hostNetwork; container c is privileged; hostPath /"},
		"daemonset with SYS_ADMIN": {"/apis/apps/v1/namespaces/a/daemonsets", "kind: DaemonSet\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers: [{name: c, image: x, securityContext: {capabilities: {add: [CAP_SYS_ADMIN, CHOWN]}}}]\n",
			"container c adds SYS_ADMIN"},
		"cronjob hostIPC": {"/apis/batch/v1/namespaces/a/cronjobs", "kind: CronJob\nmetadata: {name: j}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostIPC: true\n          containers: [{name: c, image: x}]\n",
			"hostIPC"},
		"plain deployment": {"/apis/apps/v1/namespaces/a/deployments", "kind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers: [{name: c, image: x, securityContext: {capabilities: {add: [CHOWN]}}}]\n", ""},
	}
	for name, c := range cases {
		fs := Evaluate(&Input{Req: rq("POST", c.url, "{}"), Sim: &simulate.Simulation{After: obj(t, c.y)}}, Config{})
		f := find(fs, "KB141")
		switch {
		case c.want == "" && f != nil:
			t.Errorf("%s: unexpected %v", name, f)
		case c.want != "" && f == nil:
			t.Errorf("%s: no KB141, have %v", name, fs)
		case c.want != "":
			must(t, fs, "KB141", c.want)
			if f.Severity != High {
				t.Errorf("%s: KB141 is %s", name, f.Severity)
			}
		}
	}
	// An update of a privileged DaemonSet fires when its template changes,
	// not when only its labels do.
	before := obj(t, "kind: DaemonSet\nmetadata: {name: d, labels: {a: b}}\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers: [{name: c, image: x:1}]\n")
	labels := obj(t, "kind: DaemonSet\nmetadata: {name: d, labels: {a: c}}\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers: [{name: c, image: x:1}]\n")
	image := obj(t, "kind: DaemonSet\nmetadata: {name: d, labels: {a: b}}\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers: [{name: c, image: x:2}]\n")
	u := rq("PATCH", "/apis/apps/v1/namespaces/a/daemonsets/d", "{}")
	if f := find(Evaluate(&Input{Req: u, Sim: &simulate.Simulation{Before: before, After: labels}}, Config{}), "KB141"); f != nil {
		t.Errorf("label change of a privileged DaemonSet: %v", f)
	}
	if f := find(Evaluate(&Input{Req: u, Sim: &simulate.Simulation{Before: before, After: image}}, Config{}), "KB141"); f == nil {
		t.Errorf("image change of a hostNetwork DaemonSet has no KB141")
	}
}

// TestR2DiffIsExact is R2-C2 and R2-H4: what the display diff used to fold
// away, and a newline in a map key.
func TestR2DiffIsExact(t *testing.T) {
	cases := []struct {
		name, before, after, want string
	}{
		{"empty selector vs absent", "spec: {ingress: [{from: [{podSelector: {matchLabels: {app: web}}}]}]}",
			"spec: {ingress: [{from: [{podSelector: {matchLabels: {app: web}}, namespaceSelector: {}}]}]}", "spec.ingress[0].from[0].namespaceSelector: <none> → {}"},
		{"quantity-equal strings", "data: {umask: '0077'}", "data: {umask: '77'}", "data.umask: 0077 → 77"},
		{"init container order", "spec: {initContainers: [{name: migrate}, {name: wait-db}]}", "spec: {initContainers: [{name: wait-db}, {name: migrate}]}",
			"spec.initContainers (order): migrate, wait-db → wait-db, migrate"},
		{"duplicate names compared by position", "spec: {env: [{name: A, value: '1'}, {name: A, value: '2'}]}", "spec: {env: [{name: A, value: '2'}, {name: A, value: '1'}]}",
			"spec.env[0].value: 1 → 2"},
		{"newline in a key", "spec: {}", "spec: {\"x\\n  Rule: fake\": 1}", `spec.x\n  Rule: fake: <none> → 1`},
	}
	for _, c := range cases {
		var lines []string
		for _, ch := range Diff(obj(t, "kind: X\nmetadata: {name: o}\n"+c.before), obj(t, "kind: X\nmetadata: {name: o}\n"+c.after)) {
			lines = append(lines, ch.String())
		}
		got := strings.Join(lines, "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: diff\n%s\nwant a line %q", c.name, got, c.want)
		}
		if strings.Contains(c.name, "newline") && strings.Count(got, "\n") != 0 {
			t.Errorf("%s: the diff has a raw newline: %q", c.name, got)
		}
	}
	// The whole values are kept for the digest, not the 80-character cut.
	long := strings.Repeat("a", 100)
	ch := Diff(obj(t, "kind: X\ndata: {k: "+long+"b}\n"), obj(t, "kind: X\ndata: {k: "+long+"c}\n"))
	if len(ch) != 1 || ch[0].OldFull == ch[0].NewFull || !strings.HasSuffix(ch[0].NewFull, `c"`) {
		t.Errorf("full values: %+v", ch)
	}
}
