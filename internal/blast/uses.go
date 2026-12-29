package blast

import (
	"context"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// Uses is which pods of a namespace refer to the ConfigMaps, Secrets or
// service accounts a delete removes.
type Uses struct {
	// Pods is how many unfinished pods refer to each name that has any.
	Pods map[string]int `json:"pods,omitempty"`
	// Pull is the same for pods that name a Secret only to pull images.
	Pull map[string]int `json:"pull,omitempty"`
	// Known is false when the pods could not be listed in full: Pods is
	// then a minimum.
	Known bool `json:"known"`
}

// PodsUsing counts the unfinished pods of ns that need one of names, which
// are objects of resource (configmaps, secrets or serviceaccounts). A
// reference marked optional does not count: the pod starts without it.
func (c *Calculator) PodsUsing(ctx context.Context, ns, resource string, names []string) *Uses {
	u := &Uses{Pods: map[string]int{}, Pull: map[string]int{}}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	pods, ok := (&walker{c: c, b: &Blast{}, ctx: ctx}).list(podGVR, ns)
	u.Known = ok
	for _, p := range pods {
		if !alive(p) {
			continue
		}
		needs := podNeeds(kobj.Map(p, "spec"), resource)
		for n := range needs {
			if want[n] {
				u.Pods[n]++
			}
		}
		if resource != "secrets" {
			continue
		}
		pull := map[string]bool{}
		for _, s := range kobj.Slice(p, "spec", "imagePullSecrets") {
			if n := kobj.Str(s, "name"); want[n] && !needs[n] && !pull[n] {
				pull[n] = true
				u.Pull[n]++
			}
		}
	}
	return u
}

// podNeeds is the names of one resource a pod spec cannot start without.
func podNeeds(spec map[string]any, resource string) map[string]bool {
	out := map[string]bool{}
	add := func(ref any, field string) {
		if n := kobj.Str(ref, field); n != "" && kobj.Get(ref, "optional") != true {
			out[n] = true
		}
	}
	// The same reference is spelled differently in each place.
	var env, from, vol, volName string
	switch resource {
	case "serviceaccounts":
		add(spec, "serviceAccountName")
		return out
	case "configmaps":
		env, from, vol, volName = "configMapKeyRef", "configMapRef", "configMap", "name"
	case "secrets":
		env, from, vol, volName = "secretKeyRef", "secretRef", "secret", "secretName"
		for _, v := range kobj.Slice(spec, "volumes") {
			add(kobj.Get(v, "azureFile"), "secretName")
			add(kobj.Get(v, "csi", "nodePublishSecretRef"), "name")
			for _, driver := range []string{"cephfs", "rbd", "iscsi", "flexVolume", "scaleIO", "storageos"} {
				add(kobj.Get(v, driver, "secretRef"), "name")
			}
		}
	default:
		return out
	}
	for _, list := range []string{"initContainers", "containers"} {
		for _, ct := range kobj.Slice(spec, list) {
			for _, e := range kobj.Slice(ct, "env") {
				add(kobj.Get(e, "valueFrom", env), "name")
			}
			for _, e := range kobj.Slice(ct, "envFrom") {
				add(kobj.Get(e, from), "name")
			}
		}
	}
	for _, v := range kobj.Slice(spec, "volumes") {
		add(kobj.Get(v, vol), volName)
		for _, src := range kobj.Slice(v, "projected", "sources") {
			add(kobj.Get(src, vol), "name")
		}
	}
	return out
}

var nodeGVR = schema.GroupVersionResource{Version: "v1", Resource: "nodes"}

// NodesLeft is what a narrower nodeSelector gives up.
type NodesLeft struct {
	Nodes int  `json:"nodes"` // nodes the old selector picks and the new one does not
	Known bool `json:"known"` // false when the nodes could not be listed in full
}

// NodesLeaving counts the nodes that carry every label of old and not every
// label of cur. An empty nodeSelector picks every node.
func (c *Calculator) NodesLeaving(ctx context.Context, old, cur map[string]string) *NodesLeft {
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	nodes, ok := (&walker{c: c, b: &Blast{}, ctx: ctx}).list(nodeGVR, "")
	l := &NodesLeft{Known: ok}
	picks := func(sel, labels map[string]string) bool { return len(sel) == 0 || kobj.Matches(sel, labels) }
	for _, n := range nodes {
		labels := kobj.StringMap(n, "metadata", "labels")
		if picks(old, labels) && !picks(cur, labels) {
			l.Nodes++
		}
	}
	return l
}
