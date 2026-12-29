package consequence

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// KB136–KB140, KB144, KB145: each fires on the write that hurts and stays
// quiet on the everyday edit next to it.

func sev(t *testing.T, fs []Finding, id string, want Severity) {
	t.Helper()
	if f := find(fs, id); f == nil || f.Severity != want {
		t.Fatalf("%s should be %s: %+v", id, want, fs)
	}
}

func TestReclaimDelete(t *testing.T) {
	pv := func(policy, phase string) string {
		return "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: pv-1}\nspec: {persistentVolumeReclaimPolicy: " + policy + ", claimRef: {namespace: shop, name: data}}\nstatus: {phase: " + phase + "}\n"
	}
	const url = "/api/v1/persistentvolumes/pv-1"
	fs := eval(t, "PATCH", url, pv("Retain", "Bound"), pv("Delete", "Bound"))
	must(t, fs, "KB136", "PersistentVolume pv-1 (claim shop/data) changes Retain → Delete", "when its claim is deleted")
	sev(t, fs, "KB136", High)
	fs = eval(t, "PATCH", url, pv("Retain", "Released"), pv("Delete", "Released"))
	must(t, fs, "KB136", "deleted at once")
	sev(t, fs, "KB136", Critical)
	none(t, eval(t, "PATCH", url, pv("Delete", "Bound"), pv("Retain", "Bound")), "KB136")
	none(t, eval(t, "PATCH", url, pv("Delete", "Bound"), pv("Delete", "Bound")), "KB136")
	none(t, eval(t, "POST", "/api/v1/persistentvolumes", "", pv("Delete", "Pending")), "KB136")

	sts := func(p string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: shop}\nspec: {replicas: 3, persistentVolumeClaimRetentionPolicy: " + p + "}\n"
	}
	const surl = "/apis/apps/v1/namespaces/shop/statefulsets/db"
	fs = eval(t, "PATCH", surl, sts("{whenDeleted: Retain, whenScaled: Retain}"), sts("{whenDeleted: Delete, whenScaled: Retain}"))
	must(t, fs, "KB136", "whenDeleted is now Delete")
	if strings.Contains(find(fs, "KB136").Message, "whenScaled") {
		t.Fatal("whenScaled did not change")
	}
	none(t, eval(t, "PATCH", surl, sts("{whenDeleted: Delete, whenScaled: Delete}"), sts("{whenDeleted: Retain, whenScaled: Retain}")), "KB136")
}

func TestRouteRemoved(t *testing.T) {
	ing := "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web, namespace: shop}\nspec: {rules: [{host: shop.example.com}, {host: a.example.com}, {host: a.example.com}]}\n"
	fs := eval(t, "DELETE", "/apis/networking.k8s.io/v1/namespaces/shop/ingresses/web", ing, ing)
	must(t, fs, "KB137", "deletes ingress web", "for a.example.com, shop.example.com no longer reach")
	sev(t, fs, "KB137", High)
	route := "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: web, namespace: shop}\nspec: {hostnames: [shop.example.com]}\n"
	must(t, eval(t, "DELETE", "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/web", route, route), "KB137", "shop.example.com")
	gw := "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: web, namespace: shop}\nspec: {listeners: [{name: http}]}\n"
	must(t, eval(t, "DELETE", "/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/web", gw, gw), "KB137", "the hosts it serves")
	class := "apiVersion: networking.k8s.io/v1\nkind: IngressClass\nmetadata: {name: nginx}\n"
	none(t, eval(t, "DELETE", "/apis/networking.k8s.io/v1/ingressclasses/nginx", class, class), "KB137")
}

func TestInUseDeleted(t *testing.T) {
	run := func(resource, kind string, u *blast.Uses) []Finding {
		o := obj(t, "apiVersion: v1\nkind: "+kind+"\nmetadata: {name: app, namespace: shop}\n")
		return Evaluate(&Input{Req: rq("DELETE", "/api/v1/namespaces/shop/"+resource+"/app", ""),
			Sim: &simulate.Simulation{Before: o, After: o}, Uses: u}, Config{})
	}
	fs := run("configmaps", "ConfigMap", &blast.Uses{Known: true, Pods: map[string]int{"app": 3}})
	must(t, fs, "KB138", "deletes configmap that pods use now: app (3 pod(s))", "does not start again")
	sev(t, fs, "KB138", High)
	must(t, run("secrets", "Secret", &blast.Uses{Pods: map[string]int{"app": 1}}), "KB138", "deletes secret")
	must(t, run("serviceaccounts", "ServiceAccount", &blast.Uses{Known: true, Pods: map[string]int{"app": 1}}), "KB138", "refuses their tokens")
	none(t, run("configmaps", "ConfigMap", &blast.Uses{Known: true}), "KB138")
	none(t, run("configmaps", "ConfigMap", nil), "KB138")
	fs = run("configmaps", "ConfigMap", &blast.Uses{})
	must(t, fs, "KB138", "could not list every pod")
	sev(t, fs, "KB138", Info)
}

func TestSuspended(t *testing.T) {
	cron := func(s string) string {
		return "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: backup, namespace: shop}\nspec: {schedule: \"0 3 * * *\", suspend: " + s + "}\n"
	}
	const curl = "/apis/batch/v1/namespaces/shop/cronjobs/backup"
	fs := eval(t, "PATCH", curl, cron("false"), cron("true"))
	must(t, fs, "KB139", "suspends cronjob/backup (schedule 0 3 * * *)")
	sev(t, fs, "KB139", Warn)
	none(t, eval(t, "PATCH", curl, cron("true"), cron("false")), "KB139")
	none(t, eval(t, "PATCH", curl, cron("true"), cron("true")), "KB139")
	none(t, eval(t, "POST", "/apis/batch/v1/namespaces/shop/cronjobs", "", cron("true")), "KB139")
	job := func(s, active string) string {
		return "apiVersion: batch/v1\nkind: Job\nmetadata: {name: load, namespace: shop}\nspec: {suspend: " + s + "}\nstatus: {" + active + "}\n"
	}
	const jurl = "/apis/batch/v1/namespaces/shop/jobs/load"
	fs = eval(t, "PATCH", jurl, job("false", "active: 2"), job("true", "active: 2"))
	must(t, fs, "KB139", "its 2 active pod(s) are stopped")
	sev(t, fs, "KB139", High)
	sev(t, eval(t, "PATCH", jurl, job("false", ""), job("true", "")), "KB139", Warn)
}

func TestDaemonSetPlacement(t *testing.T) {
	ds := func(spec string) string {
		return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: logs, namespace: shop}\nspec: {template: {spec: {" + spec + "}}}\nstatus: {currentNumberScheduled: 4}\n"
	}
	const url = "/apis/apps/v1/namespaces/shop/daemonsets/logs"
	fs := eval(t, "PATCH", url, ds("nodeSelector: {os: linux}"), ds("nodeSelector: {os: linux, spare: \"true\"}"))
	must(t, fs, "KB140", "daemonset/logs may leave nodes (it runs on 4 node(s) now)", "must now have the label spare=true;")
	sev(t, fs, "KB140", High)
	none(t, eval(t, "PATCH", url, ds("nodeSelector: {os: linux}"), ds("")), "KB140")
	none(t, eval(t, "PATCH", url, ds("nodeSelector: {os: linux}, priorityClassName: a"), ds("nodeSelector: {os: linux}, priorityClassName: b")), "KB140")
	aff := func(v string) string {
		return "affinity: {nodeAffinity: {requiredDuringSchedulingIgnoredDuringExecution: {nodeSelectorTerms: [{matchExpressions: [{key: pool, operator: In, values: [" + v + "]}]}]}}}"
	}
	must(t, eval(t, "PATCH", url, ds(""), ds(aff("a"))), "KB140", "required node affinity changes")
	none(t, eval(t, "PATCH", url, ds(aff("a")), ds("")), "KB140")
	none(t, eval(t, "PATCH", url, ds(aff("a")), ds(aff("a"))), "KB140")
}

func TestCRDVersionRemoved(t *testing.T) {
	crd := func(v string) string {
		return "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: widgets.example.com}\nspec: {versions: [" + v + "]}\n"
	}
	const url = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com"
	both := crd("{name: v1, served: true}, {name: v1beta1, served: true}")
	fs := eval(t, "PATCH", url, both, crd("{name: v1, served: true}, {name: v1beta1, served: false}"))
	must(t, fs, "KB144", "no longer serves version v1beta1")
	sev(t, fs, "KB144", High)
	must(t, eval(t, "PATCH", url, both, crd("{name: v1, served: true}")), "KB144", "v1beta1")
	none(t, eval(t, "PATCH", url, crd("{name: v1, served: true}"), both), "KB144")
	none(t, eval(t, "PATCH", url, crd("{name: v1, served: true}, {name: old, served: false}"), crd("{name: v1, served: true}")), "KB144")
}

func TestAccessRemoved(t *testing.T) {
	rb := func(subjects string) string {
		return "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: ci, namespace: shop}\nroleRef: {kind: ClusterRole, name: view}\nsubjects: [" + subjects + "]\n"
	}
	const url = "/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings/ci"
	two := rb("{kind: ServiceAccount, name: bot, namespace: shop}, {kind: User, name: ann}")
	fs := eval(t, "DELETE", url, two, two)
	must(t, fs, "KB145", "deletes rolebinding ci: ServiceAccount", "User ann", "ClusterRole view")
	sev(t, fs, "KB145", Warn)
	must(t, eval(t, "PATCH", url, two, rb("{kind: User, name: ann}")), "KB145", "no longer binds ServiceAccount")
	none(t, eval(t, "PATCH", url, rb("{kind: User, name: ann}"), two), "KB145")
	none(t, eval(t, "DELETE", url, rb(""), rb("")), "KB145")
	role := "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: ops}\n"
	must(t, eval(t, "DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterroles/ops", role, role), "KB145", "deletes clusterrole ops")
}
