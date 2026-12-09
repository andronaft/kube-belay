package consequence

import (
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
)

// KB118, KB132 and KB134: a write that removes a process or a guardrail
// says so, and the everyday edit next to it stays quiet.

func depWith(containers string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  replicas: 3
  template:
    spec:
      containers:
` + containers
}

const twoContainers = `        - name: web
          image: nginx:1.27
          ports:
            - {name: http, containerPort: 8080}
            - {containerPort: 9090}
        - name: sidecar
          image: busybox:1.36
`

func TestContainerRemoved(t *testing.T) {
	before := depWith(twoContainers)
	after := depWith(`        - name: web
          image: nginx:1.27
          ports:
            - {name: http, containerPort: 8080}
`)
	fs := eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, after)
	must(t, fs, "KB118", "container sidecar is removed from deployment/web", "on the next rollout that process stops")
	if f := find(fs, "KB118"); f.Severity != High {
		t.Fatalf("a removed container is high: %+v", f)
	}
	must(t, fs, "KB116", "rolling restart")

	// An init container and a container together.
	withInit := strings.Replace(before, "template:\n    spec:\n", "template:\n    spec:\n      initContainers: [{name: migrate, image: busybox:1.36}]\n", 1)
	fs = eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", withInit, after)
	must(t, fs, "KB118", "init container migrate and container sidecar are removed", "those processes stop")

	// A CronJob says when the process stops.
	cron := func(body string) string {
		return "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: night, namespace: shop}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers: [" + body + "]\n"
	}
	fs = eval(t, "PATCH", "/apis/batch/v1/namespaces/shop/cronjobs/night", cron("{name: job, image: a:1}, {name: extra, image: b:1}"), cron("{name: job, image: a:1}"))
	must(t, fs, "KB118", "container extra is removed from cronjob/night", "jobs it creates from now on do not run that process")

	pod := func(body string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: shop}\nspec: {containers: [" + body + "]}\n"
	}
	fs = eval(t, "PATCH", "/api/v1/namespaces/shop/pods/p", pod("{name: a, image: a:1}, {name: b, image: b:1}"), pod("{name: a, image: a:1}"))
	must(t, fs, "KB118", "container b is removed from pod/p", "that process stops")
	if strings.Contains(find(fs, "KB118").Message, "rollout") {
		t.Fatal("a Pod has no rollout")
	}
}

func TestNamedPortRemoved(t *testing.T) {
	before := depWith(twoContainers)
	// The named port goes; the unnamed one stays. Only the name is a finding.
	after := depWith(`        - name: web
          image: nginx:1.27
          ports:
            - {containerPort: 9090}
        - name: sidecar
          image: busybox:1.36
`)
	fs := eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, after)
	must(t, fs, "KB118", "named port http (containerPort 8080) on container web is removed from deployment/web", "a Service that targets that name")
	if f := find(fs, "KB118"); f.Severity != Warn {
		t.Fatalf("a removed port is a warning: %+v", f)
	}
	// The port number of a name that stays is not a removal.
	renumbered := strings.Replace(before, "containerPort: 8080", "containerPort: 8081", 1)
	none(t, eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, renumbered), "KB118")
	// A port with no name, dropped.
	unnamed := depWith(`        - name: web
          image: nginx:1.27
          ports:
            - {name: http, containerPort: 8080}
        - name: sidecar
          image: busybox:1.36
`)
	none(t, eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, unnamed), "KB118")
	// Renaming a port removes the old name.
	renamed := strings.Replace(before, "name: http", "name: https", 1)
	must(t, eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, renamed), "KB118", "named port http")
}

func TestContainerEditsStayQuiet(t *testing.T) {
	before := depWith(twoContainers)
	// Adding a container, reordering, an image bump: no KB118.
	added := depWith(twoContainers + "        - name: metrics\n          image: exporter:1\n")
	none(t, eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, added), "KB118")
	reordered := depWith(`        - name: sidecar
          image: busybox:1.36
        - name: web
          image: nginx:1.27
          ports:
            - {name: http, containerPort: 8080}
            - {containerPort: 9090}
`)
	none(t, eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, reordered), "KB118")
	bumped := strings.Replace(before, "nginx:1.27", "nginx:1.28", 1)
	fs := eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", before, bumped)
	none(t, fs, "KB118")
	must(t, fs, "KB116")
	// A new Deployment removes nothing.
	none(t, eval(t, "POST", "/apis/apps/v1/namespaces/shop/deployments", "", before), "KB118")
	if p := strings.Join(PossibleFor(rq("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", "")), ","); !strings.Contains(p, "KB118") {
		t.Fatalf("PossibleFor a deployment: %s", p)
	}
	if p := strings.Join(PossibleFor(rq("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web/scale", "")), ","); strings.Contains(p, "KB118") {
		t.Fatalf("a scale does not remove a container: %s", p)
	}
}

func np(name, selector string) string {
	return "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: " + name + ", namespace: shop}\nspec: {podSelector: " + selector + ", policyTypes: [Ingress], ingress: [{from: [{podSelector: {matchLabels: {app: web}}}]}]}\n"
}

func TestNetworkPolicyDeleted(t *testing.T) {
	url := "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/lock"
	lock := np("lock", "{matchLabels: {app: db}}")
	fs := eval(t, "DELETE", url, lock, lock, func(in *Input) {
		in.Blast = &blast.Blast{Total: 1}
		in.Selected = &blast.Selected{Namespace: "shop", Pods: 4, Known: true}
	})
	must(t, fs, "KB132", "deletes NetworkPolicy lock", "the 4 pod(s) its selector matches now", "does not know whether another policy still covers")
	if f := find(fs, "KB132"); f.Severity != High {
		t.Fatalf("a deleted NetworkPolicy is high, not critical: %+v", f)
	}
	// Every pod of the namespace.
	fs = eval(t, "DELETE", url, np("lock", "{}"), np("lock", "{}"), func(in *Input) {
		in.Blast = &blast.Blast{Total: 1}
		in.Selected = &blast.Selected{Namespace: "shop", Pods: 7, All: true, Known: true}
	})
	must(t, fs, "KB132", "every pod of namespace shop (7 now)")
	// No count when the pods were not read.
	fs = eval(t, "DELETE", url, lock, lock, func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB132", "the pods its selector matches")
	// An edit is not a deletion, and a policy that still allows something is not KB129.
	none(t, eval(t, "PATCH", url, lock, np("lock", "{matchLabels: {app: other}}")), "KB132")
	if p := strings.Join(PossibleFor(rq("DELETE", url, "")), ","); !strings.Contains(p, "KB132") {
		t.Fatalf("PossibleFor: %s", p)
	}
}

func wh(name, policy, extra string) string {
	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: ` + name + `}
webhooks:
  - name: check.example.com
    failurePolicy: ` + policy + `
    clientConfig: {url: https://127.0.0.1:8443, caBundle: QUFB}
` + extra
}

func TestWebhookGuardrail(t *testing.T) {
	url := "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/gate"
	before := wh("gate", "Fail", "")
	// Deleted: critical, the word yes.
	fs := eval(t, "DELETE", url, before, before, func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB132", "deletes ValidatingWebhookConfiguration gate", "webhook(s) check.example.com", "no longer refuses a request when nothing answers")
	if f := find(fs, "KB132"); f.Severity != Critical {
		t.Fatalf("deleting a webhook configuration is critical: %+v", f)
	}
	// failurePolicy Fail → Ignore, and the default (field absent) is Fail.
	ignored := wh("gate", "Ignore", "")
	fs = eval(t, "PATCH", url, before, ignored)
	must(t, fs, "KB132", "webhook check.example.com of ValidatingWebhookConfiguration gate: failurePolicy Fail → Ignore", "allowed instead of refused")
	if find(fs, "KB132").Severity != Critical {
		t.Fatal("Fail → Ignore is critical")
	}
	// The field left out is Fail, the API default.
	omitted := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: gate}
webhooks:
  - name: check.example.com
    clientConfig: {url: https://127.0.0.1:8443, caBundle: QUFB}
`
	fs = eval(t, "PATCH", url, omitted, ignored)
	must(t, fs, "KB132", "failurePolicy Fail → Ignore")
	// The other way is a stronger guardrail.
	none(t, eval(t, "PATCH", url, ignored, before), "KB132")
	// A webhook removed from the list.
	only := wh("gate", "Fail", "")
	two := wh("gate", "Fail", "  - name: other.example.com\n    failurePolicy: Fail\n    clientConfig: {url: https://127.0.0.1:8444, caBundle: QUFB}\n")
	fs = eval(t, "PATCH", url, two, only)
	must(t, fs, "KB132", "webhook other.example.com is removed from ValidatingWebhookConfiguration gate")
	if find(fs, "KB132").Severity != High {
		t.Fatal("removing one webhook is high")
	}
	// A new webhook, a caBundle rotation, and creating the configuration say nothing.
	none(t, eval(t, "PATCH", url, only, two), "KB132")
	rotated := strings.Replace(before, "caBundle: QUFB", "caBundle: QkJC", 1)
	none(t, eval(t, "PATCH", url, before, rotated), "KB132")
	none(t, eval(t, "POST", url, "", before), "KB132")

	// A ValidatingAdmissionPolicy and its binding, deleted.
	pol := "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata: {name: check}\n"
	fs = eval(t, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/check", pol, pol, func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB132", "deletes ValidatingAdmissionPolicy check", "no longer evaluates its rules")
	if find(fs, "KB132").Severity != High {
		t.Fatal("an admission policy delete is high")
	}
	bind := "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata: {name: bind}\n"
	fs = eval(t, "DELETE", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/bind", bind, bind, func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB132", "deletes ValidatingAdmissionPolicyBinding bind", "no longer applied")
	// Editing the policy's rules is not this finding.
	edited := pol + "spec: {validations: [{expression: 'true'}]}\n"
	none(t, eval(t, "PATCH", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/check", pol, edited), "KB132")
}

func ns(labels string) string {
	return "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop, labels: {" + labels + "}}\n"
}

func TestPodSecurityRelaxed(t *testing.T) {
	url := "/api/v1/namespaces/shop"
	fs := eval(t, "PATCH", url, ns("pod-security.kubernetes.io/enforce: restricted"), ns("pod-security.kubernetes.io/enforce: privileged"))
	must(t, fs, "KB132", "namespace shop: pod-security.kubernetes.io/enforce restricted → privileged", "pods the restricted profile refused can now be admitted")
	fs = eval(t, "PATCH", url, ns("pod-security.kubernetes.io/enforce: baseline"), ns("pod-security.kubernetes.io/enforce: privileged"))
	must(t, fs, "KB132", "baseline → privileged")
	fs = eval(t, "PATCH", url, ns("pod-security.kubernetes.io/enforce: restricted, team: a"), ns("team: a"))
	must(t, fs, "KB132", "label pod-security.kubernetes.io/enforce=restricted is removed")
	// Tightening, adding the label, an audit label, another label, a level kube-belay does not know.
	for _, c := range []struct{ name, before, after string }{
		{"tighten", ns("pod-security.kubernetes.io/enforce: baseline"), ns("pod-security.kubernetes.io/enforce: restricted")},
		{"add", ns("team: a"), ns("team: a, pod-security.kubernetes.io/enforce: restricted")},
		{"audit", ns("pod-security.kubernetes.io/audit: restricted"), ns("team: a")},
		{"other label", ns("team: a"), ns("team: b")},
		{"unknown level", ns("pod-security.kubernetes.io/enforce: restricted"), ns("pod-security.kubernetes.io/enforce: custom")},
	} {
		if fs := eval(t, "PATCH", url, c.before, c.after); find(fs, "KB132") != nil {
			t.Errorf("%s: %+v", c.name, find(fs, "KB132"))
		}
	}
	none(t, eval(t, "POST", url, "", ns("pod-security.kubernetes.io/enforce: privileged")), "KB132")
}

func node(spec string) string {
	return "apiVersion: v1\nkind: Node\nmetadata: {name: worker}\nspec: {" + spec + "}\n"
}

func TestNodeChanged(t *testing.T) {
	url := "/api/v1/nodes/worker"
	fs := eval(t, "PATCH", url, node(""), node("unschedulable: true"))
	must(t, fs, "KB134", "node worker is cordoned", "scheduler places no new pods on it")
	if find(fs, "KB134").Severity != High {
		t.Fatal("a cordon is high")
	}
	// Cordon and a NoSchedule taint in one patch (what kubectl drain sends first).
	both := node("unschedulable: true, taints: [{key: node.kubernetes.io/unschedulable, effect: NoSchedule}]")
	fs = eval(t, "PATCH", url, node(""), both)
	must(t, fs, "KB134", "is cordoned", "gains taint node.kubernetes.io/unschedulable:NoSchedule")
	if find(fs, "KB134").Severity != High {
		t.Fatal("cordon with a NoSchedule taint stays high")
	}
	// NoSchedule alone is a warning. NoExecute evicts.
	fs = eval(t, "PATCH", url, node(""), node("taints: [{key: dedicated, value: db, effect: NoSchedule}]"))
	must(t, fs, "KB134", "gains taint dedicated=db:NoSchedule", "places no new pods that do not tolerate it")
	if find(fs, "KB134").Severity != Warn {
		t.Fatalf("NoSchedule is a warning: %+v", find(fs, "KB134"))
	}
	fs = eval(t, "PATCH", url, node(""), node("taints: [{key: dedicated, value: db, effect: NoExecute}]"))
	must(t, fs, "KB134", "dedicated=db:NoExecute", "pods that do not tolerate it are evicted")
	if find(fs, "KB134").Severity != High {
		t.Fatal("NoExecute is high")
	}
	// Uncordon, a taint removed, PreferNoSchedule, a label, a status update: quiet.
	none(t, eval(t, "PATCH", url, node("unschedulable: true"), node("")), "KB134")
	none(t, eval(t, "PATCH", url, node("taints: [{key: dedicated, value: db, effect: NoSchedule}]"), node("")), "KB134")
	none(t, eval(t, "PATCH", url, node(""), node("taints: [{key: soft, value: ok, effect: PreferNoSchedule}]")), "KB134")
	labeled := "apiVersion: v1\nkind: Node\nmetadata: {name: worker, labels: {disk: ssd}}\nspec: {}\n"
	none(t, eval(t, "PATCH", url, node(""), labeled), "KB134")
	none(t, eval(t, "PATCH", url+"/status", node(""), node("unschedulable: true")), "KB134")
	// A new node, even cordoned, is not an agent cordoning one.
	none(t, eval(t, "POST", url, "", node("unschedulable: true")), "KB134")

	// Deleted: the pods are not in the blast radius, and the prompt says so.
	n := node("")
	fs = eval(t, "DELETE", url, n, n, func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB134", "deletes node worker", "not owned by its node", "does not list them")
	if p := strings.Join(PossibleFor(rq("DELETE", url, "")), ","); !strings.Contains(p, "KB134") {
		t.Fatalf("PossibleFor delete: %s", p)
	}
	if p := strings.Join(PossibleFor(rq("PATCH", url+"/status", "")), ","); strings.Contains(p, "KB134") {
		t.Fatalf("a status patch is not a cordon: %s", p)
	}
	if p := strings.Join(PossibleFor(rq("PATCH", url, "")), ","); !strings.Contains(p, "KB134") {
		t.Fatalf("PossibleFor patch: %s", p)
	}
}
