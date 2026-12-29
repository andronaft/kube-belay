package blast

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/andronaft/kube-belay/internal/simulate"
)

func factsRig(objs ...map[string]any) *Calculator {
	listKinds := map[schema.GroupVersionResource]string{
		podGVR: "PodList", pvcGVR: "PersistentVolumeClaimList", pvGVR: "PersistentVolumeList", svcGVR: "ServiceList",
		scGVR: "StorageClassList", stsGVR: "StatefulSetList", hpaGVR: "HorizontalPodAutoscalerList", nodeGVR: "NodeList",
	}
	var ro []runtime.Object
	for _, o := range objs {
		ro = append(ro, u(o))
	}
	return &Calculator{Dynamic: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, ro...), Budget: time.Second}
}

func meta(name string, extra map[string]any) map[string]any {
	m := map[string]any{"name": name, "namespace": "shop", "uid": "uid-" + name}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func claimObj(name, pv string, extra map[string]any) map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": meta(name, extra), "spec": map[string]any{"volumeName": pv}}
}

func pvObj(name, reclaim string) map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "PersistentVolume", "metadata": map[string]any{"name": name},
		"spec": map[string]any{"persistentVolumeReclaimPolicy": reclaim, "capacity": map[string]any{"storage": "1Gi"}}}
}

func podObj(name string, labels map[string]any, claim string) map[string]any {
	spec := map[string]any{}
	if claim != "" {
		spec["volumes"] = []any{map[string]any{"name": "d", "persistentVolumeClaim": map[string]any{"claimName": claim}}}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": meta(name, map[string]any{"labels": labels}), "spec": spec,
		"status": map[string]any{"phase": "Running"}}
}

func stsObj(whenScaled string, start int64) map[string]any {
	spec := map[string]any{"replicas": int64(3), "volumeClaimTemplates": []any{map[string]any{"metadata": map[string]any{"name": "data"}}},
		"persistentVolumeClaimRetentionPolicy": map[string]any{"whenScaled": whenScaled}}
	if start > 0 {
		spec["ordinals"] = map[string]any{"start": start}
	}
	return map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": meta("db", nil), "spec": spec}
}

func TestStatefulSetScale(t *testing.T) {
	ctx := context.Background()
	sts := stsObj("Delete", 0)
	c := factsRig(sts, claimObj("data-db-0", "pv0", nil), claimObj("data-db-1", "pv1", nil), claimObj("data-db-2", "pv2", nil),
		pvObj("pv0", "Delete"), pvObj("pv1", "Delete"), pvObj("pv2", "Delete"), podObj("db-2", nil, "data-db-2"))
	// Read through /scale: the StatefulSet is fetched.
	sd := c.ForStatefulSetScale(ctx, "shop", "db", nil, 3, 2)
	if sd == nil || len(sd.Pods) != 1 || sd.Pods[0] != "db-2" || !sd.ClaimsDeleted || len(sd.Claims) != 1 || sd.Unknown != "" {
		t.Fatalf("3 → 2: %+v", sd)
	}
	if p := sd.Claims[0]; p.Name != "data-db-2" || !p.DataLost() || p.Size != "1Gi" || len(p.UsedBy) != 1 || p.UsedBy[0] != "db-2" {
		t.Fatalf("claim: %+v", p)
	}
	sd = c.ForStatefulSetScale(ctx, "shop", "db", sts, 3, 0)
	if len(sd.Pods) != 3 || len(sd.Claims) != 3 {
		t.Fatalf("3 → 0: %+v", sd)
	}
	if c.ForStatefulSetScale(ctx, "shop", "db", sts, 2, 3) != nil || c.ForStatefulSetScale(ctx, "shop", "db", sts, 3, 3) != nil {
		t.Fatal("a scale up or no change has no scale-down")
	}
	// spec.ordinals.start moves the numbers.
	sd = factsRig(claimObj("data-db-7", "pv7", nil), pvObj("pv7", "Retain")).ForStatefulSetScale(ctx, "shop", "db", stsObj("Retain", 5), 3, 2)
	if sd.Pods[0] != "db-7" || sd.ClaimsDeleted || len(sd.Claims) != 1 || sd.Claims[0].DataLost() {
		t.Fatalf("ordinals.start 5: %+v", sd)
	}
	// A claim that is already being deleted is marked.
	sd = factsRig(claimObj("data-db-2", "pv2", map[string]any{"deletionTimestamp": "2026-11-29T10:00:00Z"}), pvObj("pv2", "Delete")).
		ForStatefulSetScale(ctx, "shop", "db", stsObj("Retain", 0), 3, 2)
	if len(sd.Claims) != 1 || !sd.Claims[0].Terminating {
		t.Fatalf("terminating claim: %+v", sd)
	}
	// The StatefulSet cannot be read; a volume cannot be read.
	if sd = factsRig().ForStatefulSetScale(ctx, "shop", "db", nil, 3, 2); sd.Unknown == "" {
		t.Fatalf("unreadable StatefulSet: %+v", sd)
	}
	sd = factsRig(claimObj("data-db-2", "gone", nil)).ForStatefulSetScale(ctx, "shop", "db", sts, 3, 2)
	if sd.Unknown == "" || !sd.Claims[0].MaybeLost() {
		t.Fatalf("unreadable volume: %+v", sd)
	}
}

func TestAutoscalersAndSelected(t *testing.T) {
	ctx := context.Background()
	hpa := func(name, kind, target string) map[string]any {
		return map[string]any{"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler", "metadata": meta(name, nil),
			"spec": map[string]any{"scaleTargetRef": map[string]any{"kind": kind, "name": target}, "maxReplicas": int64(10)}}
	}
	c := factsRig(hpa("web", "Deployment", "web"), hpa("other", "Deployment", "api"), hpa("sts", "StatefulSet", "web"),
		podObj("a", map[string]any{"app": "web"}, ""), podObj("b", map[string]any{"app": "web", "tier": "x"}, ""), podObj("c", map[string]any{"app": "db"}, ""))
	hs, ok := c.Autoscalers(ctx, "shop", "deployment", "web")
	if !ok || len(hs) != 1 || hs[0].Name != "web" || hs[0].Min != 1 || hs[0].Max != 10 {
		t.Fatalf("autoscalers: %+v %v", hs, ok)
	}
	if s := c.PodsSelected(ctx, "shop", map[string]any{"matchLabels": map[string]any{"app": "web"}}); !s.Known || s.All || s.Pods != 2 {
		t.Fatalf("matchLabels: %+v", s)
	}
	if s := c.PodsSelected(ctx, "shop", nil); !s.Known || !s.All || s.Pods != 3 {
		t.Fatalf("empty selector: %+v", s)
	}
	expr := map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": "Exists"}}}
	if s := c.PodsSelected(ctx, "shop", expr); !s.Known || s.Pods != 1 {
		t.Fatalf("matchExpressions: %+v", s)
	}
}

// A delete that stops the last pod a claim's own delete was waiting for.
func TestPendingClaim(t *testing.T) {
	pod := podObj("db-1", nil, "data-db-1")
	other := podObj("reader", nil, "shared")
	c, _ := rig(t, 0, 0, pod, other, pvObj("pv1", "Delete"), pvObj("pv2", "Delete"),
		claimObj("data-db-1", "pv1", map[string]any{"deletionTimestamp": "2026-11-29T10:00:00Z"}),
		claimObj("shared", "pv2", map[string]any{"deletionTimestamp": "2026-11-29T10:00:00Z"}),
		claimObj("idle", "pv2", nil))
	c.Budget = time.Second
	b := c.ForDelete(context.Background(), del("/api/v1/namespaces/shop/pods/db-1"), &simulate.Simulation{Before: pod, After: pod})
	if len(b.PVCs) != 1 || b.PVCs[0].Name != "data-db-1" || !b.PVCs[0].Terminating || !b.PVCs[0].DataLost() {
		t.Fatalf("want the pending claim data-db-1 only (shared still has a user, idle is not being deleted): %+v", b.PVCs)
	}
}

// More HPAs than one page: the first page's matches are returned, and the
// list is reported as not read in full.
func TestAutoscalersMoreThanOnePage(t *testing.T) {
	hpa := map[string]any{"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler", "metadata": meta("web", nil),
		"spec": map[string]any{"scaleTargetRef": map[string]any{"kind": "Deployment", "name": "web"}, "maxReplicas": int64(10)}}
	c := factsRig(hpa)
	fc := c.Dynamic.(*dynamicfake.FakeDynamicClient)
	fc.PrependReactor("list", "horizontalpodautoscalers", func(a clienttesting.Action) (bool, runtime.Object, error) {
		l := &unstructured.UnstructuredList{Object: map[string]any{"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscalerList",
			"metadata": map[string]any{"continue": "next-page"}}}
		l.Items = []unstructured.Unstructured{{Object: hpa}}
		return true, l, nil
	})
	hs, ok := c.Autoscalers(context.Background(), "shop", "deployment", "web")
	if ok || len(hs) != 1 {
		t.Fatalf("autoscalers: %+v %v", hs, ok)
	}
}
