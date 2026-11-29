package consequence

import (
	"errors"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// The wave 2 rule pack. Each case is a write that got "no known risk"
// before; the last test is the other side: everyday writes stay quiet.

func eval(t *testing.T, method, url, before, after string, mod ...func(*Input)) []Finding {
	t.Helper()
	in := &Input{Req: rq(method, url, "{}"), Sim: &simulate.Simulation{}}
	if before != "" {
		in.Sim.Before = obj(t, before)
	}
	if after != "" {
		in.Sim.After = obj(t, after)
	}
	for _, m := range mod {
		m(in)
	}
	return Evaluate(in, Config{})
}

func sts(replicas string) string {
	return `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec:
  replicas: ` + replicas + `
  persistentVolumeClaimRetentionPolicy: {whenScaled: Delete, whenDeleted: Retain}
  template: {spec: {containers: [{name: c, image: "postgres:16.2"}]}}
  volumeClaimTemplates: [{metadata: {name: data}}]
`
}

func TestStatefulSetScaleDown(t *testing.T) {
	claim := blast.PVC{Namespace: "shop", Name: "data-db-2", Volume: "pvc-123", Reclaim: "Delete", Size: "16Mi", UsedBy: []string{"db-2"}}
	url := "/apis/apps/v1/namespaces/shop/statefulsets/db"
	// whenScaled Delete, the volume has reclaim policy Delete: data loss.
	fs := eval(t, "PATCH", url, sts("3"), sts("2"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 3, To: 2, Pods: []string{"db-2"}, Claims: []blast.PVC{claim}, ClaimsDeleted: true}
	})
	must(t, fs, "KB122", "from 3 to 2", "db-2", "data-db-2", "whenScaled is Delete")
	must(t, fs, "KB102", "shop/data-db-2 is destroyed", "whenScaled is Delete", "pvc-123 (16Mi)", "reclaim policy Delete")
	if MaxSeverity(fs) != Critical {
		t.Fatalf("data loss on a scale-down is critical: %+v", fs)
	}
	// The same through /scale (the Scale object carries no StatefulSet).
	scale := func(n string) string {
		return "apiVersion: autoscaling/v1\nkind: Scale\nmetadata: {name: db, namespace: shop}\nspec: {replicas: " + n + "}\n"
	}
	fs = eval(t, "PATCH", url+"/scale", scale("3"), scale("2"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 3, To: 2, Pods: []string{"db-2"}, Claims: []blast.PVC{claim}, ClaimsDeleted: true}
	})
	must(t, fs, "KB122", "db-2")
	must(t, fs, "KB102", "data-db-2")
	// whenScaled Retain: the pod stops, the claim stays; a warning.
	fs = eval(t, "PATCH", url, sts("3"), sts("2"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 3, To: 2, Pods: []string{"db-2"}, Claims: []blast.PVC{claim}}
	})
	must(t, fs, "KB122", "stay (whenScaled is Retain)")
	none(t, fs, "KB102")
	if f := find(fs, "KB122"); f.Severity != Warn {
		t.Fatalf("claims that stay: warn, got %s", f.Severity)
	}
	// Retain, but the claim's delete was already waiting for the pod.
	pending := claim
	pending.Terminating = true
	fs = eval(t, "PATCH", url, sts("3"), sts("2"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 3, To: 2, Pods: []string{"db-2"}, Claims: []blast.PVC{pending}}
	})
	must(t, fs, "KB102", "already being deleted")
	// The claims could not be read: data loss is not ruled out.
	fs = eval(t, "PATCH", url, sts("3"), sts("2"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 3, To: 2, Pods: []string{"db-2"}, Unknown: "could not list the PersistentVolumeClaims of shop"}
	})
	must(t, fs, "KB102", "may be destroyed", "could not list")
	// A volume that could not be read.
	unread := blast.PVC{Namespace: "shop", Name: "data-db-2", Volume: "pvc-123", ReclaimUnknown: true, Why: "could not read PersistentVolume pvc-123"}
	fs = eval(t, "PATCH", url, sts("3"), sts("2"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 3, To: 2, Pods: []string{"db-2"}, Claims: []blast.PVC{unread}, ClaimsDeleted: true, Unknown: "could not read every volume"}
	})
	must(t, fs, "KB102", "may be destroyed")
	must(t, fs, "KB109", "scale-down")
	// Many pods are named up to five.
	fs = eval(t, "PATCH", url, sts("9"), sts("1"), func(in *Input) {
		in.Scale = &blast.ScaleDown{Name: "db", From: 9, To: 1, Pods: []string{"db-1", "db-2", "db-3", "db-4", "db-5", "db-6", "db-7", "db-8"}}
	})
	must(t, fs, "KB122", "db-5 and 3 more", "no PersistentVolumeClaims")
}

func TestPendingClaimOnDelete(t *testing.T) {
	b := &blast.Blast{Target: blast.Ref{Kind: "StatefulSet", Namespace: "shop", Name: "db"}, Total: 3, Pods: 2,
		PVCs: []blast.PVC{{Namespace: "shop", Name: "data-db-1", Volume: "pvc-9", Reclaim: "Delete", Terminating: true, UsedBy: []string{"db-1"}}}}
	fs := eval(t, "DELETE", "/apis/apps/v1/namespaces/shop/statefulsets/db", sts("2"), sts("2"), func(in *Input) { in.Blast = b })
	must(t, fs, "KB102", "shop/data-db-1 is destroyed", "already being deleted and only waits for the pods that use it", "used by pod db-1")
}

func deploy(image, resources, strategy string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  replicas: 3
  strategy: ` + strategy + `
  template:
    spec:
      containers:
        - name: web
          image: "` + image + `"
          resources: ` + resources + `
`
}

const (
	res512  = `{requests: {cpu: 100m, memory: 256Mi}, limits: {memory: 512Mi, cpu: "1"}}`
	rolling = `{type: RollingUpdate, rollingUpdate: {maxUnavailable: 25%, maxSurge: 25%}}`
	dURL    = "/apis/apps/v1/namespaces/shop/deployments/web"
)

func TestFloatingImage(t *testing.T) {
	for img, want := range map[string]string{
		"nginx:latest": "tag latest", "nginx": "no tag", "registry.local:5000/team/app": "no tag",
		"registry.local:5000/team/app:latest": "tag latest",
		"nginx:1.27":                          "", "registry.local:5000/team/app:v1": "", "nginx@sha256:abc": "", "nginx:latest@sha256:abc": "",
	} {
		got := floatingImage(img)
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("floatingImage(%q) = %q, want %q", img, got, want)
		}
	}
	fs := eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:latest", res512, rolling))
	must(t, fs, "KB123", "container web runs nginx:latest (tag latest)")
	fs = eval(t, "POST", "/apis/apps/v1/namespaces/shop/deployments", "", deploy("nginx", res512, rolling))
	must(t, fs, "KB123", "no tag, which means latest")
	// It ran latest before and the write does not touch the image: quiet.
	fs = eval(t, "PATCH", dURL, deploy("nginx:latest", res512, rolling), strings.Replace(deploy("nginx:latest", res512, rolling), "replicas: 3", "replicas: 4", 1))
	none(t, fs, "KB123")
}

func TestResourcesLowered(t *testing.T) {
	low := `{requests: {cpu: 100m, memory: 256Mi}, limits: {memory: 128Mi, cpu: "1"}}`
	fs := eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", low, rolling))
	must(t, fs, "KB124", "memory limit 512Mi → 128Mi", "OOMKilled")
	if find(fs, "KB124").Severity != High {
		t.Fatal("a lower memory limit is high")
	}
	fs = eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", "{}", rolling))
	must(t, fs, "KB124", "loses its memory limit (was 512Mi)", "loses its cpu request (was 100m)", "loses its memory request")
	if find(fs, "KB124").Severity != Warn {
		t.Fatal("removed resources are a warning")
	}
	// Raised limits and the same limit spelled differently: quiet.
	up := `{requests: {cpu: 100m, memory: 256Mi}, limits: {memory: 1Gi, cpu: "2"}}`
	none(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", up, rolling)), "KB124")
	same := `{requests: {cpu: "0.1", memory: 256Mi}, limits: {memory: 536870912, cpu: 1000m}}`
	none(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", same, rolling)), "KB124")
}

func TestRolloutAllAtOnce(t *testing.T) {
	all := `{type: RollingUpdate, rollingUpdate: {maxUnavailable: 100%}}`
	fs := eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", res512, all))
	must(t, fs, "KB125", "gets maxUnavailable 100%", "all its pods at the same time")
	fs = eval(t, "POST", "/apis/apps/v1/namespaces/shop/deployments", "", deploy("nginx:1.27", res512, all))
	must(t, fs, "KB125", "has maxUnavailable 100%")
	// The setting was there; a new image rolls out with it.
	fs = eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, all), deploy("nginx:1.28", res512, all))
	must(t, fs, "KB125", "this rollout may stop all its pods")
	// The setting was there and the template does not change: quiet.
	none(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, all), strings.Replace(deploy("nginx:1.27", res512, all), "replicas: 3", "replicas: 4", 1)), "KB125")
	// A number that covers every replica; a number that does not.
	three := `{type: RollingUpdate, rollingUpdate: {maxUnavailable: 3}}`
	must(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", res512, three)), "KB125", "maxUnavailable 3")
	one := `{type: RollingUpdate, rollingUpdate: {maxUnavailable: 1}}`
	none(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.27", res512, one)), "KB125")
	ds := func(mu string) string {
		return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: agent, namespace: shop}\nspec:\n  updateStrategy: {type: RollingUpdate, rollingUpdate: {maxUnavailable: " + mu + "}}\n  template: {spec: {containers: [{name: c, image: \"a:1\"}]}}\n"
	}
	must(t, eval(t, "PATCH", "/apis/apps/v1/namespaces/shop/daemonsets/agent", ds("1"), ds(`"100%"`)), "KB125", "daemonset/agent")
}

func pvc(finalizers, deleting string) string {
	return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: data, namespace: shop, finalizers: " + finalizers + deleting + "}\nspec: {volumeName: pvc-1}\n"
}

func TestFinalizerRemoved(t *testing.T) {
	url := "/api/v1/namespaces/shop/persistentvolumeclaims/data"
	prot := `["kubernetes.io/pvc-protection"]`
	del := `, deletionTimestamp: "2026-11-29T10:00:00Z"`
	// The last finalizer of a claim that is being deleted: the delete
	// happens now, and it is judged as a delete.
	b := &blast.Blast{Target: blast.Ref{Kind: "PersistentVolumeClaim", Namespace: "shop", Name: "data"}, Total: 1,
		PVCs: []blast.PVC{{Namespace: "shop", Name: "data", Volume: "pvc-1", Reclaim: "Delete", UsedBy: []string{"db-0"}}}}
	fs := eval(t, "PATCH", url, pvc(prot, del), pvc("[]", del), func(in *Input) { in.Blast = b })
	must(t, fs, "KB126", "removes the last finalizer (kubernetes.io/pvc-protection (it keeps a claim while a pod uses it))", "deleted at once")
	must(t, fs, "KB102", "shop/data is destroyed", "used by pod db-0")
	// One of two, on an object that is being deleted.
	fs = eval(t, "PATCH", url, pvc(`["kubernetes.io/pvc-protection", "example.com/backup"]`, del), pvc(prot, del))
	must(t, fs, "KB126", "removes finalizer example.com/backup", "1 finalizer(s) remain")
	// On an object that is not being deleted.
	fs = eval(t, "PATCH", url, pvc(prot, ""), pvc("[]", ""))
	must(t, fs, "KB126", "when it is deleted")
	// Adding one, or leaving them alone: quiet.
	none(t, eval(t, "PATCH", url, pvc("[]", ""), pvc(prot, "")), "KB126")
	none(t, eval(t, "PATCH", url, pvc(prot, ""), pvc(prot, "")), "KB126")
}

func TestPDBRemoved(t *testing.T) {
	pdb := "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata: {name: web, namespace: shop}\nspec: {minAvailable: 2, selector: {matchLabels: {app: web}}}\n"
	fs := eval(t, "DELETE", "/apis/policy/v1/namespaces/shop/poddisruptionbudgets/web", pdb, pdb, func(in *Input) {
		in.Blast = &blast.Blast{Total: 1}
		in.Selected = &blast.Selected{Namespace: "shop", Pods: 3, Known: true}
	})
	must(t, fs, "KB127", "deletes PodDisruptionBudget web", "the 3 pod(s) it guards")
	fs = eval(t, "DELETE", "/apis/policy/v1/namespaces/shop/poddisruptionbudgets/web", pdb, pdb)
	must(t, fs, "KB127", "the pods it guards")
}

func TestAutoscalerOverride(t *testing.T) {
	hpa := func(in *Input) { in.Autoscalers = []blast.Autoscaler{{Name: "web", Min: 2, Max: 10}} }
	up := strings.Replace(deploy("nginx:1.27", res512, rolling), "replicas: 3", "replicas: 20", 1)
	fs := eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), up, hpa)
	must(t, fs, "KB128", "HorizontalPodAutoscaler web sets the replicas of deployment/web (between 2 and 10)", "3 → 20", "20 is outside its range")
	// Replicas do not change: quiet, whatever targets the workload.
	none(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), deploy("nginx:1.28", res512, rolling), hpa), "KB128")
	// No autoscaler: a scale up says nothing at all.
	if fs := eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), up); len(fs) != 0 {
		t.Fatalf("a scale up without an autoscaler has no finding: %+v", fs)
	}
}

func netpol(spec string) string {
	return "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: lock, namespace: shop}\nspec: " + spec + "\n"
}

func TestNetworkDenyAll(t *testing.T) {
	url := "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies"
	all := func(in *Input) { in.Selected = &blast.Selected{Namespace: "shop", Pods: 7, All: true, Known: true} }
	fs := eval(t, "POST", url, "", netpol(`{podSelector: {}, policyTypes: [Ingress, Egress]}`), all)
	must(t, fs, "KB129", "allows no incoming and no outgoing traffic for every pod of namespace shop (7 now)", "DNS")
	// policyTypes left out: Ingress is the default.
	fs = eval(t, "POST", url, "", netpol(`{podSelector: {matchLabels: {app: db}}}`), func(in *Input) {
		in.Selected = &blast.Selected{Namespace: "shop", Pods: 2, Known: true}
	})
	must(t, fs, "KB129", "no incoming traffic for the 2 pod(s) its selector matches now")
	if strings.Contains(find(fs, "KB129").Message, "outgoing") {
		t.Fatal("egress is not closed")
	}
	// A policy that allows something in each direction it names: quiet.
	allow := netpol(`{podSelector: {}, policyTypes: [Ingress], ingress: [{from: [{podSelector: {}}]}]}`)
	none(t, eval(t, "POST", url, "", allow, all), "KB129")
	// An update that leaves a deny-all as it was (a label): quiet. One that
	// widens who it selects: asked again.
	deny := netpol(`{podSelector: {matchLabels: {app: db}}, policyTypes: [Ingress]}`)
	none(t, eval(t, "PATCH", url+"/lock", deny, strings.Replace(deny, "name: lock,", "name: lock, labels: {a: b},", 1), all), "KB129")
	must(t, eval(t, "PATCH", url+"/lock", deny, netpol(`{podSelector: {}, policyTypes: [Ingress]}`), all), "KB129", "every pod")
	// An allow rule removed turns it into a deny-all.
	must(t, eval(t, "PATCH", url+"/lock", allow, netpol(`{podSelector: {}, policyTypes: [Ingress]}`), all), "KB129")
}

func TestDefaultStorageClass(t *testing.T) {
	sc := func(def string) string {
		return "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: standard, annotations: {storageclass.kubernetes.io/is-default-class: \"" + def + "\"}}\nprovisioner: x\n"
	}
	url := "/apis/storage.k8s.io/v1/storageclasses/standard"
	fs := eval(t, "DELETE", url, sc("true"), sc("true"), func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB130", "deletes the default StorageClass standard", "stay Pending")
	must(t, eval(t, "PATCH", url, sc("true"), sc("false")), "KB130", "stops being the default")
	none(t, eval(t, "DELETE", url, sc("false"), sc("false"), func(in *Input) { in.Blast = &blast.Blast{Total: 1} }), "KB130")
	none(t, eval(t, "PATCH", url, sc("false"), sc("true")), "KB130")
}

func TestUnknownKindDelete(t *testing.T) {
	cr := "apiVersion: db.example.com/v1\nkind: Database\nmetadata: {name: orders, namespace: shop}\n"
	fs := eval(t, "DELETE", "/apis/db.example.com/v1/namespaces/shop/databases/orders", cr, cr, func(in *Input) { in.Blast = &blast.Blast{Total: 1} })
	must(t, fs, "KB155", "does not know what a database.db.example.com does when it is deleted", "outside the cluster")
	if find(fs, "KB155").Severity != High {
		t.Fatal("KB155 is high")
	}
	list := "apiVersion: db.example.com/v1\nkind: DatabaseList\nitems:\n  - metadata: {name: a}\n  - metadata: {name: b}\n"
	fs = eval(t, "DELETE", "/apis/db.example.com/v1/namespaces/shop/databases", "", list, func(in *Input) { in.Blast = &blast.Blast{Total: 2} })
	must(t, fs, "KB155", "(2 of them)")
	// Built-in kinds, and writes that are not deletes, are not judged by it.
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app, namespace: shop}\n"
	none(t, eval(t, "DELETE", "/api/v1/namespaces/shop/configmaps/app", cm, cm, func(in *Input) { in.Blast = &blast.Blast{Total: 1} }), "KB155")
	none(t, eval(t, "PATCH", "/apis/db.example.com/v1/namespaces/shop/databases/orders", cr, cr), "KB155")
	// A dry run that cannot be done counts it among what is not ruled out.
	if p := strings.Join(PossibleFor(rq("DELETE", "/apis/db.example.com/v1/namespaces/shop/databases/orders", "")), ","); !strings.Contains(p, "KB155") {
		t.Fatalf("PossibleFor: %s", p)
	}
}

// Everyday writes get no finding from the new rules: a label, an
// annotation, a ConfigMap edit, a scale up, an image bump to a fixed tag.
func TestEverydayWritesStayQuiet(t *testing.T) {
	d := deploy("nginx:1.27", res512, rolling)
	cm := func(v string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app, namespace: shop}\ndata: {LOG_LEVEL: " + v + "}\n"
	}
	cases := []struct{ name, method, url, before, after string }{
		{"label", "PATCH", dURL, d, strings.Replace(d, "name: web,", "name: web, labels: {team: a},", 1)},
		{"annotate", "PATCH", dURL, d, strings.Replace(d, "name: web,", "name: web, annotations: {note: x},", 1)},
		{"configmap edit", "PATCH", "/api/v1/namespaces/shop/configmaps/app", cm("info"), cm("debug")},
		{"configmap create", "POST", "/api/v1/namespaces/shop/configmaps", "", cm("info")},
		{"scale up", "PATCH", dURL, d, strings.Replace(d, "replicas: 3", "replicas: 5", 1)},
		{"statefulset scale up", "PATCH", "/apis/apps/v1/namespaces/shop/statefulsets/db", sts("2"), sts("3")},
		{"create with a fixed tag", "POST", "/apis/apps/v1/namespaces/shop/deployments", "", d},
	}
	for _, c := range cases {
		if fs := eval(t, c.method, c.url, c.before, c.after); len(fs) != 0 {
			t.Errorf("%s: want no finding, got %+v", c.name, fs)
		}
	}
	// An image bump to a fixed tag is the rolling restart it always was.
	fs := eval(t, "PATCH", dURL, d, deploy("nginx:1.28", res512, rolling))
	if ids(fs) != "KB116" {
		t.Errorf("image bump: want KB116 only, got %s", ids(fs))
	}
}

// Review of wave 2: a scale up inside the autoscaler's range is info; a
// write to a namespace's /finalize is KB126 whatever its dry run says.
func TestWave2ReviewFixes(t *testing.T) {
	hpa := func(in *Input) { in.Autoscalers = []blast.Autoscaler{{Name: "web", Min: 2, Max: 10}} }
	up := strings.Replace(deploy("nginx:1.27", res512, rolling), "replicas: 3", "replicas: 8", 1)
	if f := find(eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), up, hpa), "KB128"); f == nil || f.Severity != Info {
		t.Fatalf("scale up inside the range: info, got %+v", f)
	}
	down := strings.Replace(deploy("nginx:1.27", res512, rolling), "replicas: 3", "replicas: 2", 1)
	if f := find(eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), down, hpa), "KB128"); f == nil || f.Severity != Warn {
		t.Fatalf("scale down under an autoscaler: warn, got %+v", f)
	}
	ns := "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop}\nspec: {finalizers: []}\n"
	must(t, eval(t, "PUT", "/api/v1/namespaces/shop/finalize", ns, ns), "KB126", "namespace shop", "without waiting for what is in it")
	in := &Input{Req: rq("PUT", "/api/v1/namespaces/shop/finalize", "{}"), Sim: &simulate.Simulation{Err: errors.New("no dry run"), Untrusted: true}}
	must(t, Evaluate(in, Config{}), "KB126", "namespace shop")
}

// The autoscalers could not be listed in full: KB128 says so, at info.
func TestAutoscalersUnknown(t *testing.T) {
	up := strings.Replace(deploy("nginx:1.27", res512, rolling), "replicas: 3", "replicas: 5", 1)
	f := find(eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), up, func(in *Input) { in.AutoscalersUnknown = true }), "KB128")
	if f == nil || f.Severity != Info || !strings.Contains(f.Message, "could not list every HorizontalPodAutoscaler") {
		t.Fatalf("%+v", f)
	}
	none(t, eval(t, "PATCH", dURL, deploy("nginx:1.27", res512, rolling), up), "KB128")
}

// The fenceposts as the Deployment controller resolves them, and KB125 on
// them: replicas 1, maxSurge 0, maxUnavailable 25% stops the only pod.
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
	// The default strategy with one replica surges first: no KB125.
	def := strings.Replace(one, "  strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 0, maxUnavailable: \"25%\"}}\n", "", 1)
	none(t, eval(t, "PATCH", dURL, def, strings.Replace(def, "1.25.3", "1.999", 1)), "KB125")
}

// Resuming a paused Deployment says what it releases.
func TestResumeSaysWhatItReleases(t *testing.T) {
	d := deploy("nginx:1.27", res512, rolling)
	paused := strings.Replace(d, "replicas: 3", "replicas: 3\n  paused: true", 1)
	must(t, eval(t, "PATCH", dURL, paused, d), "KB116", "rolls out whatever was changed in its pod template while it was paused")
}
