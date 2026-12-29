package blast

import (
	"context"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// Uses is which pods of a namespace refer to the ConfigMaps, Secrets or
// service accounts a delete removes.
type Uses struct {
	// Pods is how many unfinished pods refer to each name that has any.
	Pods map[string]int `json:"pods,omitempty"`
	// Known is false when the pods could not be listed in full: Pods is
	// then a minimum.
	Known bool `json:"known"`
}

// PodsUsing counts the unfinished pods of ns that need one of names, which
// are objects of resource (configmaps, secrets or serviceaccounts). A
// reference marked optional does not count: the pod starts without it.
func (c *Calculator) PodsUsing(ctx context.Context, ns, resource string, names []string) *Uses {
	u := &Uses{Pods: map[string]int{}}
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
		for n := range podNeeds(kobj.Map(p, "spec"), resource) {
			if want[n] {
				u.Pods[n]++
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
		for _, s := range kobj.Slice(spec, "imagePullSecrets") {
			add(s, "name")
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
