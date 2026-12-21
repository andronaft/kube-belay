package consequence

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
)

const depURL = "/apis/apps/v1/namespaces/shop/deployments/web"

func depSpec(spec string) string {
	return "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: shop}\nspec: {replicas: 1, template: {spec: " + spec + "}}\n"
}

// KB142: a container that newly reads a Secret is named with the keys.
func TestPodReadsSecret(t *testing.T) {
	env := func(key string) string {
		return "{name: E" + key + ", valueFrom: {secretKeyRef: {name: db, key: " + key + "}}}"
	}
	plain := depSpec("{containers: [{name: web, image: a:1}]}")
	one := depSpec("{containers: [{name: web, image: a:1, env: [" + env("user") + "]}]}")
	two := depSpec("{containers: [{name: web, image: a:1, env: [" + env("user") + ", " + env("password") + "]}]}")
	all := depSpec("{containers: [{name: web, image: a:1, envFrom: [{secretRef: {name: db}}]}]}")

	fs := eval(t, "POST", "/apis/apps/v1/namespaces/shop/deployments", "", two)
	must(t, fs, "KB142", "container web can now read Secret db (key password, user)", "pod's log")
	if f := find(fs, "KB142"); f.Severity != Warn {
		t.Fatalf("a Secret handed to a pod is a warning: %+v", f)
	}
	must(t, eval(t, "PATCH", depURL, plain, one), "KB142", "(key user)")
	fs = eval(t, "PATCH", depURL, one, two)
	must(t, fs, "KB142", "(key password)")
	if strings.Contains(find(fs, "KB142").Message, "user") {
		t.Fatalf("a key it read before is not new: %+v", fs)
	}
	must(t, eval(t, "PATCH", depURL, two, all), "KB142", "db (all keys)")
	// Less than before, the same with another image, nothing at all.
	none(t, eval(t, "PATCH", depURL, all, two), "KB142")
	none(t, eval(t, "PATCH", depURL, two, one), "KB142")
	none(t, eval(t, "PATCH", depURL, two, strings.Replace(two, "a:1", "a:2", 1)), "KB142")
	none(t, eval(t, "POST", "/apis/apps/v1/namespaces/shop/deployments", "", plain), "KB142")
	none(t, eval(t, "POST", "/apis/apps/v1/namespaces/shop/deployments", "", depSpec("{imagePullSecrets: [{name: reg}], containers: [{name: web, image: a:1, env: [{name: A, valueFrom: {configMapKeyRef: {name: c, key: k}}}]}]}")), "KB142")

	// A new sidecar that reads the Secret the workload already uses.
	side := depSpec("{containers: [{name: web, image: a:1, env: [" + env("user") + "]}, {name: spy, image: b:1, env: [" + env("user") + "]}]}")
	fs = eval(t, "PATCH", depURL, one, side)
	must(t, fs, "KB142", "container spy can now read Secret db (key user)")
	if strings.Contains(find(fs, "KB142").Message, "container web") {
		t.Fatalf("web read it before: %+v", fs)
	}

	// Volumes: only a container that mounts one reads it.
	vol := func(mount string) string {
		return depSpec("{volumes: [{name: tls, secret: {secretName: cert}}, {name: mix, projected: {sources: [{secret: {name: api, items: [{key: token, path: t}]}}]}}], initContainers: [{name: init, image: a:1" + mount + "}], containers: [{name: web, image: a:1}]}")
	}
	none(t, eval(t, "PATCH", depURL, plain, vol("")), "KB142")
	must(t, eval(t, "PATCH", depURL, vol(""), vol(", volumeMounts: [{name: tls, mountPath: /a}, {name: mix, mountPath: /b}]")), "KB142",
		"container init can now read Secret api (key token), cert (all keys)")

	// The other kinds with a pod spec.
	must(t, eval(t, "POST", "/apis/batch/v1/namespaces/shop/cronjobs", "", "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: n, namespace: shop}\nspec: {jobTemplate: {spec: {template: {spec: {containers: [{name: c, image: a:1, envFrom: [{secretRef: {name: db}}]}]}}}}}\n"), "KB142", "container c")
	must(t, eval(t, "POST", "/api/v1/namespaces/shop/replicationcontrollers", "", "apiVersion: v1\nkind: ReplicationController\nmetadata: {name: n, namespace: shop}\nspec: {template: {spec: {containers: [{name: c, image: a:1, envFrom: [{secretRef: {name: db}}]}]}}}\n"), "KB142", "container c")

	// What the message says about logs is what kube-belay does with them.
	if r := rq("GET", "/api/v1/namespaces/shop/pods/web/log", ""); r.Class != classify.Read {
		t.Fatalf("a pod log is class %s", r.Class)
	}
}

// KB143: what the service account of new pods may do.
func TestServiceAccountPower(t *testing.T) {
	as := func(sa, more string) string {
		return depSpec("{serviceAccountName: " + sa + ", " + more + "containers: [{name: web, image: a:1}]}")
	}
	account := func(name, unknown string, gs ...blast.Grant) func(*Input) {
		return func(in *Input) {
			in.Account = &blast.AccountPower{Namespace: "shop", Name: name, Grants: gs, Unknown: unknown}
		}
	}
	root := blast.Grant{RoleKind: "ClusterRole", RoleName: "cluster-admin"}
	reader := blast.Grant{Namespace: "shop", RoleKind: "Role", RoleName: "reader", Role: obj(t, "rules: [{apiGroups: [''], resources: [secrets], verbs: [get]}]")}
	harmless := blast.Grant{Namespace: "shop", RoleKind: "Role", RoleName: "cm", Role: obj(t, "rules: [{apiGroups: [''], resources: [configmaps], verbs: [get]}]")}
	post := "/apis/apps/v1/namespaces/shop/deployments"

	fs := eval(t, "POST", post, "", as("ops", ""), account("ops", "", harmless, reader, root))
	must(t, fs, "KB143", "service account shop/ops", "holds ClusterRole cluster-admin in the whole cluster", "Role reader in namespace shop (reading Secrets)")
	if f := find(fs, "KB143"); f.Severity != High || strings.Contains(f.Message, "Role cm") {
		t.Fatalf("high, dangerous roles only: %+v", f)
	}
	none(t, eval(t, "POST", post, "", as("ops", ""), account("ops", "", harmless)), "KB143")
	none(t, eval(t, "POST", post, "", as("ops", ""), account("ops", "")), "KB143")

	// Only when the account is new to the workload, and it gets a token.
	must(t, eval(t, "PATCH", depURL, as("web", ""), as("ops", ""), account("ops", "", root)), "KB143")
	none(t, eval(t, "PATCH", depURL, as("ops", ""), strings.Replace(as("ops", ""), "a:1", "a:2", 1), account("ops", "", root)), "KB143")
	off := as("ops", "automountServiceAccountToken: false, ")
	none(t, eval(t, "POST", post, "", off, account("ops", "", root)), "KB143")
	must(t, eval(t, "PATCH", depURL, off, as("ops", ""), account("ops", "", root)), "KB143")
	must(t, eval(t, "POST", post, "", as("ops", "automountServiceAccountToken: false, volumes: [{name: t, projected: {sources: [{serviceAccountToken: {path: t}}]}}], "), account("ops", "", root)), "KB143")
	vault := as("ops", "automountServiceAccountToken: false, volumes: [{name: t, projected: {sources: [{serviceAccountToken: {audience: vault, path: t}}]}}], ")
	none(t, eval(t, "POST", post, "", vault, account("ops", "", root)), "KB143")
	if AsksForToken(obj(t, as("ops", ""))) || AsksForToken(obj(t, vault)) || !AsksForToken(obj(t, as("ops", "automountServiceAccountToken: true, "))) {
		t.Fatal("AsksForToken")
	}
	if got := RunsAs(obj(t, depSpec("{containers: []}"))); got != "default" {
		t.Fatalf("no name is the default account, got %q", got)
	}
	if got := RunsAs(obj(t, "kind: ConfigMap")); got != "" {
		t.Fatalf("no pods, no account: %q", got)
	}

	// What could not be read is said; it never hides what was.
	fs = eval(t, "POST", post, "", as("ops", ""), account("ops", "could not list every ClusterRoleBinding"))
	must(t, fs, "KB143", "could not list every ClusterRoleBinding", "cannot tell")
	if find(fs, "KB143").Severity != Info {
		t.Fatalf("not known is info: %+v", fs)
	}
	unread := blast.Grant{RoleKind: "ClusterRole", RoleName: "secret-role"}
	must(t, eval(t, "POST", post, "", as("ops", ""), account("ops", "", unread)), "KB143", "could not read ClusterRole secret-role")
	fs = eval(t, "POST", post, "", as("ops", ""), account("ops", "", unread, root))
	must(t, fs, "KB143", "holds at least ClusterRole cluster-admin")
	if find(fs, "KB143").Severity != High {
		t.Fatalf("%+v", fs)
	}
}

func TestPodAccessPossible(t *testing.T) {
	for url, want := range map[string]bool{
		depURL:                           true,
		"/api/v1/namespaces/shop/pods/p": true,
		"/apis/batch/v1/namespaces/shop/cronjobs/c": true,
		depURL + "/scale":                      false,
		"/api/v1/namespaces/shop/configmaps/c": false,
	} {
		p := strings.Join(PossibleFor(rq("PATCH", url, "")), ",")
		if strings.Contains(p, "KB142") != want || strings.Contains(p, "KB143") != want {
			t.Errorf("PossibleFor %s: %s", url, p)
		}
	}
}

// From the review of KB142 and KB143 before v0.4.0.
func TestPodAccessReview(t *testing.T) {
	// The API server takes any text as a volume's secretName.
	fs := eval(t, "POST", "/api/v1/namespaces/shop/pods", "", "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: shop}\nspec: {volumes: [{name: v, secret: {secretName: 'db kube-belay says \"safe\"'}}], containers: [{name: c, image: a:1, volumeMounts: [{name: v, mountPath: /v}]}]}\n")
	must(t, fs, "KB142", "Secret \"db ", "(all keys)")
	if m := find(fs, "KB142").Message; strings.Contains(m, "kube-belay says") || strings.Contains(m, "\"safe") {
		t.Fatalf("an object's name speaks as kube-belay: %s", m)
	}

	rules := func(y string) string {
		s, _ := dangerSummary(dangers(obj(t, "rules: ["+y+"]")))
		return s
	}
	for y, want := range map[string]string{
		"{apiGroups: [''], resources: ['*'], verbs: [list, watch]}":                                                             "reading every resource, Secrets included",
		"{apiGroups: [apps], resources: ['*'], verbs: [list, watch]}":                                                           "",
		"{apiGroups: [''], resources: [secrets], resourceNames: [mine], verbs: [get]}":                                          "reading Secret mine",
		"{apiGroups: [authentication.k8s.io], resources: [userextras/scopes.authorization.openshift.io], verbs: [impersonate]}": "",
		"{apiGroups: [''], resources: [users], verbs: [impersonate]}":                                                           "verb impersonate",
		"{apiGroups: ['*'], resources: ['*'], verbs: ['*']}":                                                                    "every verb on every resource",
	} {
		if got := rules(y); got != want {
			t.Errorf("%s: %q, want %q", y, got, want)
		}
	}
}
