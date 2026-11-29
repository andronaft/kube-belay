package consequence

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/simulate"
)

// Wave 2: a record create that follows a stored revision of the release
// (every helm upgrade and rollback) is compared with that revision.
func TestHelmNewRevision(t *testing.T) {
	post := rq("POST", "/api/v1/namespaces/shop/secrets", "{}")
	hook := []any{map[string]any{"name": "migrate", "kind": "Job", "manifest": "kind: Job\nspec: {a: 1}", "events": []any{"pre-upgrade"}, "last_run": map[string]any{"phase": "Succeeded"}}}
	web := func(image, extra string) string {
		return "---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: " + image + "\n" + extra
	}
	role := func(verb string) string {
		return "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: app\nrules:\n  - {apiGroups: [\"\"], resources: [configmaps], verbs: [" + verb + "]}\n"
	}
	prev := record(t, "app", 3, "deployed", twoObjects+web("nginx:1.27", "")+role("get"), hook, nil)
	eval := func(after map[string]any, p map[string]any) []Finding {
		return Evaluate(&Input{Req: post, Sim: &simulate.Simulation{After: after}, HelmPrev: p}, Config{})
	}
	sev := func(fs []Finding) Severity { return find(fs, "KB154").Severity }

	// An ordinary upgrade: the same objects, new text, the same hooks (the
	// hook has not run yet in the new record).
	fresh := []any{map[string]any{"name": "migrate", "kind": "Job", "manifest": "kind: Job\nspec: {a: 1}", "events": []any{"pre-upgrade"}, "last_run": map[string]any{}}}
	fs := eval(record(t, "app", 4, "pending-upgrade", twoObjects+web("nginx:1.28", "")+role("get"), fresh, nil), prev)
	must(t, fs, "KB154", "release app, revision 4, status pending-upgrade", "the same 4 object(s) and the same hooks as revision 3", "the text of 1 of them differs (Deployment web)", "`helm rollback` to this revision applies that text")
	if sev(fs) != Info {
		t.Fatalf("the same objects and hooks: info, got %s", sev(fs))
	}
	// A new chart version changes the helm.sh/chart label of the hook's
	// object and nothing Helm would run: still the same hooks.
	relabel := []any{map[string]any{"name": "migrate", "kind": "Job", "manifest": "kind: Job\nmetadata: {labels: {helm.sh/chart: app-0.2.0}}\nspec: {a: 1}", "events": []any{"pre-upgrade"}}}
	if fs := eval(record(t, "app", 4, "pending-upgrade", twoObjects+web("nginx:1.28", "")+role("get"), relabel, nil), prev); sev(fs) != Info {
		t.Fatalf("a hook whose labels alone change: info, got %+v", fs)
	}
	// A forged record with one more object stays high, the object named.
	fs = eval(record(t, "app", 4, "deployed", twoObjects+web("nginx:1.27", "")+role("get")+"---\nkind: ConfigMap\nmetadata: {name: victim}\n", hook, nil), prev)
	must(t, fs, "KB154", "this record tells Helm (yours too", "compared with revision 3 it adds 1 object(s): ConfigMap victim")
	if sev(fs) != High {
		t.Fatalf("an added object: high, got %s", sev(fs))
	}
	// A hook with the same name and other content: Helm would run it.
	forged := []any{map[string]any{"name": "migrate", "kind": "Job", "manifest": "kind: Job\nspec: {a: 2}", "events": []any{"pre-upgrade"}}}
	fs = eval(record(t, "app", 4, "deployed", twoObjects+web("nginx:1.27", "")+role("get"), forged, nil), prev)
	must(t, fs, "KB154", "its hooks are not those of revision 3", "pre-upgrade: Job migrate")
	if sev(fs) != High {
		t.Fatalf("a changed hook: high, got %s", sev(fs))
	}
	// An added hook.
	fs = eval(record(t, "app", 4, "deployed", twoObjects+web("nginx:1.27", "")+role("get"), append(append([]any{}, hook...), map[string]any{"name": "x", "kind": "Pod", "events": []any{"pre-delete"}}), nil), prev)
	if sev(fs) != High {
		t.Fatalf("an added hook: high, got %s", sev(fs))
	}
	// The same names, but the Deployment a rollback would re-apply is now
	// privileged, or the Role grants more.
	fs = eval(record(t, "app", 4, "deployed", twoObjects+web("nginx:1.27", "          securityContext: {privileged: true}\n")+role("get"), hook, nil), prev)
	must(t, fs, "KB154", "a rollback to it would re-apply, changed: Deployment web (container web is privileged)")
	if sev(fs) != High {
		t.Fatalf("a pod spec that newly reaches the node: high, got %s", sev(fs))
	}
	fs = eval(record(t, "app", 4, "deployed", twoObjects+web("nginx:1.27", "")+role(`"*"`), hook, nil), prev)
	must(t, fs, "KB154", "Role app (what it grants changes)")
	// A Service whose exposure changes under the same name.
	svc := func(t string) string {
		return "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  type: " + t + "\n"
	}
	fs = eval(record(t, "app", 4, "deployed", twoObjects+svc("LoadBalancer"), hook, nil), record(t, "app", 3, "deployed", twoObjects+svc("ClusterIP"), hook, nil))
	must(t, fs, "KB154", "Service web (how it is exposed changes)")
	if sev(fs) != High {
		t.Fatalf("a Service newly exposed: high, got %s", sev(fs))
	}
	// An object the new chart lacks: a warning that names it.
	fs = eval(record(t, "app", 4, "pending-upgrade", twoObjects+web("nginx:1.28", ""), hook, nil), prev)
	must(t, fs, "KB154", "no longer lists Role app, which revision 3 listed")
	if sev(fs) != Warn {
		t.Fatalf("a dropped object: warn, got %s", sev(fs))
	}
	// The "previous" record is of another release, or not older: it is not
	// compared, and the create lists everything, as a first install does.
	for _, p := range []map[string]any{record(t, "other", 3, "deployed", twoObjects, nil, nil), record(t, "app", 4, "deployed", twoObjects, nil, nil), nil} {
		fs = eval(record(t, "app", 4, "deployed", twoObjects, nil, nil), p)
		must(t, fs, "KB154", "it lists 2 object(s)")
		if sev(fs) != High {
			t.Fatalf("no previous revision: high, got %s", sev(fs))
		}
	}
	// A record that does not match itself is never compared.
	bad := record(t, "app", 4, "deployed", twoObjects+web("nginx:1.27", "")+role("get"), hook, map[string]any{"owner": "helm", "name": "app", "status": "superseded", "version": "4"})
	fs = eval(bad, prev)
	if sev(fs) != High || !strings.Contains(find(fs, "KB154").Message, "does not match itself") {
		t.Fatalf("a record that does not match itself: %+v", fs)
	}
}
