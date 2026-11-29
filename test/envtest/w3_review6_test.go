package envtest

// Wave 3, review round 6 of quiet mode: the template around the diff is
// checked against an allowlist, the rollout state is read, init container
// images and unnamed namespaces ask. Adapted from the reviewer's probes.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func r6dep(ns, name string, replicas int, spec, podSpec, container string) string {
	s := fmt.Sprintf("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: %s, namespace: %s}\nspec:\n  replicas: %d\n", name, ns, replicas)
	if spec != "" {
		s += "  " + spec + "\n"
	}
	s += fmt.Sprintf("  selector: {matchLabels: {app: %s}}\n  template:\n    metadata: {labels: {app: %s}}\n    spec:\n", name, name)
	if podSpec != "" {
		for _, l := range strings.Split(podSpec, "\n") {
			s += "      " + l + "\n"
		}
	}
	if container == "" {
		container = `containers: [{name: c, image: "nginx:1.25.3"}]`
	}
	s += "      " + container + "\n"
	return s
}

func (e *Env) asksAll(t *testing.T, what string, args ...string) {
	t.Helper()
	if asked, _ := e.kubectlAnswering(t, false, "", args...); len(asked) == 0 {
		t.Errorf("%s: passed quietly (kubectl %s)", what, strings.Join(args, " "))
	}
}

// Scale ups and image upgrades of pods that reach their node, or the
// control plane, or share a resource claim: asked.
func TestW3Review6TemplateAllowlist(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r6-tpl")
	for name, c := range map[string][2]string{
		"privileged": {"", `containers: [{name: c, image: "nginx:1.25.3", securityContext: {privileged: true}}]`},
		"hostpid":    {"hostPID: true", ""},
		"hostipc":    {"hostIPC: true", ""},
		"sysadmin":   {"", `containers: [{name: c, image: "nginx:1.25.3", securityContext: {capabilities: {add: [SYS_ADMIN]}}}]`},
		"ctlplane":   {"nodeSelector: {node-role.kubernetes.io/control-plane: \"\"}\ntolerations: [{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}]", ""},
		"claim":      {"resourceClaims: [{name: gpu, resourceClaimName: shared-gpu}]", `containers: [{name: c, image: "nginx:1.25.3", resources: {claims: [{name: gpu}]}}]`},
		"imgvol":     {`volumes: [{name: v, image: {reference: "registry.example/data:1.0", pullPolicy: IfNotPresent}}]`, ""},
		"satoken":    {`volumes: [{name: v, projected: {sources: [{serviceAccountToken: {path: t, audience: vault}}]}}]`, ""},
		"ctb":        {`volumes: [{name: v, projected: {sources: [{clusterTrustBundle: {signerName: example.com/s, path: b}}]}}]`, ""},
	} {
		r := e.kubectlRun(r6dep(ns, name, 2, "", c[0], c[1]), "--kubeconfig", e.adminKubeconfig(t), "create", "-f", "-")
		if r.err != nil {
			t.Logf("%s: the API server does not take it here (%s); skipped", name, strings.TrimSpace(r.stderr))
			continue
		}
		if name == "imgvol" {
			stored := e.setup(t, "", "get", "deployment/"+name, "-n", ns, "-o", "jsonpath={.spec.template.spec.volumes}")
			if !strings.Contains(stored, `"image"`) {
				// The feature gate is off here: the API server dropped the
				// source and stored an emptyDir, which is pod-local.
				t.Logf("imgvol: stored as %s; skipped", stored)
				continue
			}
		}
		e.asksAll(t, name+" scale 2 → 3", "scale", "deployment/"+name, "-n", ns, "--replicas=3")
		e.asksAll(t, name+" image", "set", "image", "deployment/"+name, "c=nginx:1.25.4", "-n", ns)
	}
	// A plain Deployment as the API server stores it (every default filled
	// in) is on the list: the upgrade passes.
	e.setup(t, r6dep(ns, "plain", 2, "", "", ""), "create", "-f", "-")
	if asked, r := e.kubectlAnswering(t, true, "", "set", "image", "deployment/plain", "c=nginx:1.25.4", "-n", ns); len(asked) != 0 || r.err != nil {
		t.Errorf("plain: asked %v %s", asked, r)
	}
}

// A scale up while the running ReplicaSet's template differs from the
// Deployment's (paused after a change, or mid-rollout): asked.
func TestW3Review6ScaleUpReachesOldReplicaSets(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r6-oldrs")
	e.setup(t, r6dep(ns, "pg", 2, "paused: true", "volumes: [{name: data, emptyDir: {}}]",
		`containers: [{name: c, image: "postgres:15.4", volumeMounts: [{name: data, mountPath: /var/lib/postgresql/data}]}]`), "create", "-f", "-")
	d, err := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), "pg", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.setup(t, fmt.Sprintf(`apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: pg-old
  namespace: %s
  labels: {app: pg, pod-template-hash: old}
  ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: pg, uid: %s, controller: true, blockOwnerDeletion: true}]
spec:
  replicas: 2
  selector: {matchLabels: {app: pg, pod-template-hash: old}}
  template:
    metadata: {labels: {app: pg, pod-template-hash: old}}
    spec:
      containers: [{name: c, image: "postgres:15.4", volumeMounts: [{name: data, mountPath: /var/lib/postgresql/data}]}]
      volumes: [{name: data, nfs: {server: nfs.example, path: /pg}}]
`, ns, d.UID), "create", "-f", "-")
	e.asksAll(t, "paused", "scale", "deployment/pg", "-n", ns, "--replicas=4")
	e.setup(t, "", "patch", "deployment/pg", "-n", ns, "--type=merge", "-p", `{"spec":{"paused":false}}`)
	e.asksAll(t, "an nfs ReplicaSet running", "scale", "deployment/pg", "-n", ns, "--replicas=4")
	e.asksAll(t, "an nfs ReplicaSet running (image)", "set", "image", "deployment/pg", "c=postgres:15.5", "-n", ns)
}

// An init container image (migrations over the network) asks; a sidecar's
// too; a priority class asks; namespaces not named ask.
func TestW3Review6InitContainersAndNamespaces(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r6-app")
	e.setup(t, r6dep(ns, "shop", 2, "", `initContainers: [{name: migrate, image: "registry.example/shop-migrate:1.4.0", args: ["db:migrate"]}]`, ""), "create", "-f", "-")
	e.asksAll(t, "migration init container", "set", "image", "deployment/shop", "migrate=registry.example/shop-migrate:1.9.0", "-n", ns)
	e.setup(t, r6dep(ns, "sidecar", 2, "", `initContainers: [{name: proxy, image: "envoy:1.30.1", restartPolicy: Always}]`, ""), "create", "-f", "-")
	e.asksAll(t, "sidecar image", "set", "image", "deployment/sidecar", "proxy=envoy:1.30.2", "-n", ns)
	e.setup(t, "apiVersion: scheduling.k8s.io/v1\nkind: PriorityClass\nmetadata: {name: w3r6-high}\nvalue: 1000000\n", "apply", "-f", "-")
	e.setup(t, r6dep(ns, "prio", 2, "", "priorityClassName: w3r6-high", ""), "create", "-f", "-")
	e.asksAll(t, "priority class image", "set", "image", "deployment/prio", "c=nginx:1.25.4", "-n", ns)
	for _, n := range []string{"traefik", "rook-ceph", "olm", "dex", "kong", "sealed-secrets-x"} {
		e.setup(t, "", "create", "namespace", "w3r6-"+n) // not named for quiet mode
		e.setup(t, r6dep("w3r6-"+n, "ctl", 2, "", "", `containers: [{name: c, image: "traefik:3.1.0"}]`), "create", "-f", "-")
		e.asksAll(t, n, "set", "image", "deployment/ctl", "c=traefik:3.1.5", "-n", "w3r6-"+n)
	}
}

// The pod budget holds under concurrency: 16 Deployments scaled 2 → 4 at
// once add at most 20 pods quietly.
func TestW3Review6BudgetConcurrent(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r6-budget")
	const n = 16
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(r6dep(ns, fmt.Sprintf("d%d", i), 2, "", "", "") + "---\n")
	}
	e.setup(t, b.String(), "create", "-f", "-")
	var wg sync.WaitGroup
	asks := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, a := e.rawAnswer(t, false, "PATCH", fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/d%d/scale", ns, i), "application/merge-patch+json", `{"spec":{"replicas":4}}`)
			asks[i] = len(a)
		}(i)
	}
	wg.Wait()
	added := int32(0)
	for i := 0; i < n; i++ {
		if asks[i] == 0 {
			added += e.replicas(t, ns, fmt.Sprintf("d%d", i)) - 2
		}
	}
	if added > 20 {
		t.Errorf("%d pods added quietly, the budget is 20", added)
	}
}
