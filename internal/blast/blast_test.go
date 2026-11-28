package blast

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/simulate"
)

type disco struct {
	*fakediscovery.FakeDiscovery
	lists []*metav1.APIResourceList
}

func (d *disco) ServerPreferredResources() ([]*metav1.APIResourceList, error) { return d.lists, nil }

func u(o map[string]any) *unstructured.Unstructured { return &unstructured.Unstructured{Object: o} }

// rig is a fake cluster with n extra namespaced resource types (CRDs), each
// LIST of which takes `slow`, to stand in for a big, far-away cluster.
func rig(t *testing.T, n int, slow time.Duration, objs ...map[string]any) (*Calculator, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	listKinds := map[schema.GroupVersionResource]string{
		{Version: "v1", Resource: "pods"}:                                    "PodList",
		{Version: "v1", Resource: "persistentvolumeclaims"}:                  "PersistentVolumeClaimList",
		{Version: "v1", Resource: "persistentvolumes"}:                       "PersistentVolumeList",
		{Version: "v1", Resource: "services"}:                                "ServiceList",
		{Group: "apps", Version: "v1", Resource: "replicasets"}:              "ReplicaSetList",
		{Group: "apps", Version: "v1", Resource: "deployments"}:              "DeploymentList",
		{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}: "StorageClassList",
	}
	core := &metav1.APIResourceList{GroupVersion: "v1", APIResources: []metav1.APIResource{
		{Name: "pods", Kind: "Pod", Namespaced: true, Verbs: []string{"list", "delete"}},
		{Name: "persistentvolumeclaims", Kind: "PersistentVolumeClaim", Namespaced: true, Verbs: []string{"list", "delete"}},
		{Name: "services", Kind: "Service", Namespaced: true, Verbs: []string{"list", "delete"}},
	}}
	apps := &metav1.APIResourceList{GroupVersion: "apps/v1", APIResources: []metav1.APIResource{
		{Name: "replicasets", Kind: "ReplicaSet", Namespaced: true, Verbs: []string{"list", "delete"}},
		{Name: "deployments", Kind: "Deployment", Namespaced: true, Verbs: []string{"list", "delete"}},
	}}
	crds := &metav1.APIResourceList{GroupVersion: "example.com/v1"}
	for i := 0; i < n; i++ {
		r := fmt.Sprintf("things%d", i)
		crds.APIResources = append(crds.APIResources, metav1.APIResource{Name: r, Kind: fmt.Sprintf("Thing%d", i), Namespaced: true, Verbs: []string{"list", "delete"}})
		listKinds[schema.GroupVersionResource{Group: "example.com", Version: "v1", Resource: r}] = fmt.Sprintf("Thing%dList", i)
	}
	var ro []runtime.Object
	for _, o := range objs {
		ro = append(ro, u(o))
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, ro...)
	if slow > 0 {
		dyn.PrependReactor("list", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if a.GetResource().Group == "example.com" {
				time.Sleep(slow)
			}
			return false, nil, nil
		})
	}
	return &Calculator{Dynamic: dyn, Discovery: &disco{&fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}, []*metav1.APIResourceList{core, apps, crds}}, Budget: 30 * time.Millisecond}, dyn
}

func pvc() map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim",
		"metadata": map[string]any{"name": "data", "namespace": "shop", "uid": "pvc-uid"},
		"spec":     map[string]any{"volumeName": "pv-1", "storageClassName": "standard"}}
}

func pv() map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "PersistentVolume",
		"metadata": map[string]any{"name": "pv-1"},
		"spec":     map[string]any{"persistentVolumeReclaimPolicy": "Delete", "capacity": map[string]any{"storage": "1Gi"}}}
}

func del(path string) *classify.Request {
	return classify.Classify(httptest.NewRequest("DELETE", path, nil), nil)
}

// H3: the walk over 60 slow resource types runs out of time, but the
// claim's own facts come first, with their own budget: KB102's input is
// read, and the blast says it is incomplete.
func TestSlowWalkKeepsTheTargetsFacts(t *testing.T) {
	c, _ := rig(t, 60, 20*time.Millisecond, pvc(), pv())
	b := c.ForDelete(t.Context(), del("/api/v1/namespaces/shop/persistentvolumeclaims/data"), &simulate.Simulation{Before: pvc(), After: pvc()})
	if len(b.PVCs) != 1 || !b.PVCs[0].DataLost() {
		t.Fatalf("data loss not seen: %+v", b.PVCs)
	}
	if !b.Incomplete || !b.Truncated {
		t.Fatalf("the cut walk is not marked: %+v", b)
	}
}

// H3: a volume that cannot be read is "may lose data", not "no data loss".
func TestUnreadableVolumeIsMaybe(t *testing.T) {
	c, dyn := rig(t, 0, 0, pvc(), pv())
	dyn.PrependReactor("get", "persistentvolumes", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	b := c.ForDelete(t.Context(), del("/api/v1/namespaces/shop/persistentvolumeclaims/data"), &simulate.Simulation{Before: pvc(), After: pvc()})
	if len(b.PVCs) != 1 || !b.PVCs[0].MaybeLost() || !strings.Contains(b.PVCs[0].Why, "pv-1") {
		t.Fatalf("%+v", b.PVCs)
	}
	if !b.Incomplete {
		t.Fatal("not marked incomplete")
	}
}

// A cut walk in a namespace without claims rules data loss out; with a
// claim it cannot.
func TestClaimsKnown(t *testing.T) {
	dep := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "shop", "uid": "d1"}}
	c, _ := rig(t, 60, 20*time.Millisecond, dep)
	b := c.ForDelete(t.Context(), del("/apis/apps/v1/namespaces/shop/deployments/web"), &simulate.Simulation{Before: dep, After: dep})
	if !b.Incomplete || !b.ClaimsKnown {
		t.Fatalf("no claims in the namespace: %+v", b)
	}
	other := pvc()
	other["metadata"].(map[string]any)["name"] = "other"
	c, _ = rig(t, 60, 20*time.Millisecond, dep, other)
	b = c.ForDelete(t.Context(), del("/apis/apps/v1/namespaces/shop/deployments/web"), &simulate.Simulation{Before: dep, After: dep})
	if !b.Incomplete || b.ClaimsKnown {
		t.Fatalf("a claim exists, the walk was cut: %+v", b)
	}
	// A complete walk knows.
	c, _ = rig(t, 3, 0, dep, other)
	b = c.ForDelete(t.Context(), del("/apis/apps/v1/namespaces/shop/deployments/web"), &simulate.Simulation{Before: dep, After: dep})
	if b.Incomplete || !b.ClaimsKnown {
		t.Fatalf("complete walk: %+v", b)
	}
}

// Dependents are found through owner references, transitively.
func TestDependents(t *testing.T) {
	dep := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "shop", "uid": "d1"}}
	rs := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": map[string]any{"name": "web-1", "namespace": "shop", "uid": "r1",
		"ownerReferences": []any{map[string]any{"uid": "d1", "kind": "Deployment", "name": "web"}}}}
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "web-1-a", "namespace": "shop", "uid": "p1",
		"ownerReferences": []any{map[string]any{"uid": "r1", "kind": "ReplicaSet", "name": "web-1"}}}, "status": map[string]any{"phase": "Running"}}
	c, _ := rig(t, 2, 0, dep, rs, pod)
	b := c.ForDelete(t.Context(), del("/apis/apps/v1/namespaces/shop/deployments/web"), &simulate.Simulation{Before: dep, After: dep})
	if b.Total != 3 || b.Pods != 1 || b.Running != 1 {
		t.Fatalf("%+v", b)
	}
}
