// Package blast works out what else a write takes with it, from the live
// cluster, with reads only: the dependents a delete removes (owner
// references), PVC data, pods that stop, Services that lose their pods.
//
// A dry run cannot tell this: the API server only answers with the one
// object it would delete. Garbage collection, the PV controller and the
// endpoint controllers are modelled here instead, for the common cases.
package blast

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// Ref names one object.
type Ref struct {
	Kind      string `json:"kind"`
	Namespace string `json:"ns,omitempty"`
	Name      string `json:"name"`
}

func (r Ref) String() string {
	if r.Namespace == "" {
		return r.Kind + " " + r.Name
	}
	return r.Kind + " " + r.Namespace + "/" + r.Name
}

// PVC is what deleting one claim does to its data.
type PVC struct {
	Namespace    string   `json:"ns"`
	Name         string   `json:"name"`
	Volume       string   `json:"volume,omitempty"`
	Reclaim      string   `json:"reclaim,omitempty"` // Delete, Retain, Recycle, "" when unknown
	StorageClass string   `json:"storageClass,omitempty"`
	Size         string   `json:"size,omitempty"`
	UsedBy       []string `json:"usedBy,omitempty"` // pods that mount it
}

// DataLost reports whether the volume is deleted with the claim.
func (p PVC) DataLost() bool { return p.Volume != "" && p.Reclaim == "Delete" }

// Service is a Service that loses pods behind it.
type Service struct {
	Namespace string `json:"ns"`
	Name      string `json:"name"`
	Before    int    `json:"before"`
	After     int    `json:"after"`
}

// Blast is the reach of a delete.
type Blast struct {
	Target     Ref            `json:"target"`
	Objects    []Ref          `json:"-"`
	Total      int            `json:"objects"` // target included
	ByKind     map[string]int `json:"byKind,omitempty"`
	Pods       int            `json:"pods"`        // pods that stop
	Running    int            `json:"runningPods"` // of which running now
	PVCs       []PVC          `json:"pvcs,omitempty"`
	Services   []Service      `json:"services,omitempty"`
	Orphans    []Ref          `json:"orphans,omitempty"`
	Finalizers []string       `json:"finalizers,omitempty"`
	CRDKind    string         `json:"crdKind,omitempty"`
	CRDCount   int            `json:"crdInstances,omitempty"`
	Truncated  bool           `json:"truncated,omitempty"` // budget ran out: numbers are "at least"
	Notes      []string       `json:"notes,omitempty"`     // what could not be counted
}

// Calculator reads the cluster with the human's credentials.
type Calculator struct {
	Dynamic   dynamic.Interface
	Discovery discovery.DiscoveryInterface
	Budget    time.Duration // default 2s

	mu       sync.Mutex
	cached   []resource
	cachedAt time.Time
}

type resource struct {
	gvr        schema.GroupVersionResource
	kind       string
	namespaced bool
}

var (
	podGVR = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	pvcGVR = schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumeclaims"}
	pvGVR  = schema.GroupVersionResource{Version: "v1", Resource: "persistentvolumes"}
	svcGVR = schema.GroupVersionResource{Version: "v1", Resource: "services"}
	scGVR  = schema.GroupVersionResource{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}
)

// skipped kinds are noise in an inventory.
var skipped = map[string]bool{"events": true, "events.k8s.io/events": true}

// ForDelete computes the blast radius of a delete or deletecollection.
func (c *Calculator) ForDelete(ctx context.Context, r *classify.Request, sim *simulate.Simulation) *Blast {
	budget := c.Budget
	if budget <= 0 {
		budget = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	b := &Blast{ByKind: map[string]int{}}
	w := &walker{c: c, b: b, ctx: ctx, seen: map[string]bool{}}

	if r.Verb == "deletecollection" {
		w.collection(sim.After)
		w.finish()
		return b
	}
	target := sim.Before
	if target == nil {
		return nil
	}
	b.Target = refOf(target)
	b.Finalizers = stringList(kobj.Slice(target, "metadata", "finalizers"))
	w.add(target)
	switch {
	case r.Resource == "namespaces" && r.Group == "" && r.Subresource == "":
		w.namespace(r.Name)
	case r.Resource == "customresourcedefinitions":
		w.crd(target)
	default:
		if r.Namespace != "" {
			if propagation(r.Body) == "Orphan" {
				w.orphans(target)
			} else {
				w.dependents(target)
			}
			if kobj.Kind(target) == "StatefulSet" {
				w.statefulSetClaims(target)
			}
		}
	}
	w.finish()
	return b
}

// ForService counts the pods a Service selects before and after an update.
func (c *Calculator) ForService(ctx context.Context, before, after map[string]any) *Service {
	ns := kobj.Namespace(after)
	if ns == "" {
		ns = kobj.Namespace(before)
	}
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	pods, err := c.Dynamic.Resource(podGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil
	}
	count := func(obj map[string]any) int {
		sel := kobj.StringMap(obj, "spec", "selector")
		n := 0
		for _, p := range pods.Items {
			if alive(p.Object) && kobj.Matches(sel, p.GetLabels()) {
				n++
			}
		}
		return n
	}
	return &Service{Namespace: ns, Name: kobj.Name(after), Before: count(before), After: count(after)}
}

func (c *Calculator) budget() time.Duration {
	if c.Budget <= 0 {
		return 2 * time.Second
	}
	return c.Budget
}

type walker struct {
	c    *Calculator
	b    *Blast
	ctx  context.Context
	seen map[string]bool
	objs []map[string]any
}

func key(o map[string]any) string {
	if uid := kobj.UID(o); uid != "" {
		return uid
	}
	return kobj.Kind(o) + "/" + kobj.Namespace(o) + "/" + kobj.Name(o)
}

func (w *walker) add(o map[string]any) bool {
	k := key(o)
	if w.seen[k] {
		return false
	}
	w.seen[k] = true
	w.objs = append(w.objs, o)
	ref := refOf(o)
	w.b.Objects = append(w.b.Objects, ref)
	w.b.ByKind[ref.Kind]++
	return true
}

func (w *walker) note(format string, args ...any) {
	if errors.Is(w.ctx.Err(), context.DeadlineExceeded) {
		w.b.Truncated = true
		return
	}
	w.b.Notes = append(w.b.Notes, fmt.Sprintf(format, args...))
}

func (w *walker) resources() []resource {
	c := w.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && time.Since(c.cachedAt) < 30*time.Second {
		return c.cached
	}
	lists, err := c.Discovery.ServerPreferredResources()
	if err != nil && len(lists) == 0 {
		w.note("API discovery failed: %v", err)
		return nil
	}
	var out []resource
	for _, l := range lists {
		gv, err := schema.ParseGroupVersion(l.GroupVersion)
		if err != nil {
			continue
		}
		for _, ar := range l.APIResources {
			if strings.Contains(ar.Name, "/") || !has(ar.Verbs, "list") || !has(ar.Verbs, "delete") {
				continue
			}
			gr := ar.Name
			if gv.Group != "" {
				gr = gv.Group + "/" + ar.Name
			}
			if skipped[gr] {
				continue
			}
			out = append(out, resource{gvr: gv.WithResource(ar.Name), kind: ar.Kind, namespaced: ar.Namespaced})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].gvr.String() < out[j].gvr.String() })
	c.cached, c.cachedAt = out, time.Now()
	return out
}

// inNamespace lists every listable object in a namespace.
func (w *walker) inNamespace(ns string) []map[string]any {
	var all []map[string]any
	for _, res := range w.resources() {
		if !res.namespaced {
			continue
		}
		if w.ctx.Err() != nil {
			w.b.Truncated = true
			break
		}
		list, err := w.c.Dynamic.Resource(res.gvr).Namespace(ns).List(w.ctx, metav1.ListOptions{})
		if err != nil {
			w.note("could not list %s in %s", res.gvr.Resource, ns)
			continue
		}
		for _, it := range list.Items {
			o := it.Object
			if kobj.Kind(o) == "" {
				o["kind"] = res.kind
			}
			all = append(all, o)
		}
	}
	return all
}

func (w *walker) namespace(ns string) {
	for _, o := range w.inNamespace(ns) {
		w.add(o)
	}
}

func (w *walker) dependents(target map[string]any) {
	all := w.inNamespace(kobj.Namespace(target))
	children := map[string][]map[string]any{}
	for _, o := range all {
		for _, ow := range kobj.Slice(o, "metadata", "ownerReferences") {
			if uid := kobj.Str(ow, "uid"); uid != "" {
				children[uid] = append(children[uid], o)
			}
		}
	}
	queue := []string{kobj.UID(target)}
	for len(queue) > 0 {
		uid := queue[0]
		queue = queue[1:]
		for _, ch := range children[uid] {
			if w.add(ch) {
				queue = append(queue, kobj.UID(ch))
			}
		}
	}
}

func (w *walker) orphans(target map[string]any) {
	uid := kobj.UID(target)
	for _, o := range w.inNamespace(kobj.Namespace(target)) {
		for _, ow := range kobj.Slice(o, "metadata", "ownerReferences") {
			if kobj.Str(ow, "uid") == uid {
				w.b.Orphans = append(w.b.Orphans, refOf(o))
			}
		}
	}
}

// statefulSetClaims adds the claims a StatefulSet deletes with itself when
// persistentVolumeClaimRetentionPolicy.whenDeleted is Delete.
func (w *walker) statefulSetClaims(sts map[string]any) {
	if kobj.Str(sts, "spec", "persistentVolumeClaimRetentionPolicy", "whenDeleted") != "Delete" {
		return
	}
	ns, name := kobj.Namespace(sts), kobj.Name(sts)
	list, err := w.c.Dynamic.Resource(pvcGVR).Namespace(ns).List(w.ctx, metav1.ListOptions{})
	if err != nil {
		w.note("could not list PVCs in %s", ns)
		return
	}
	for _, vct := range kobj.Slice(sts, "spec", "volumeClaimTemplates") {
		prefix := kobj.Name(vct) + "-" + name + "-"
		for _, it := range list.Items {
			rest, ok := strings.CutPrefix(it.GetName(), prefix)
			if ok && rest != "" && strings.Trim(rest, "0123456789") == "" {
				o := it.Object
				o["kind"] = "PersistentVolumeClaim"
				w.add(o)
			}
		}
	}
}

func (w *walker) crd(crd map[string]any) {
	group := kobj.Str(crd, "spec", "group")
	plural := kobj.Str(crd, "spec", "names", "plural")
	w.b.CRDKind = kobj.Str(crd, "spec", "names", "kind")
	version := ""
	for _, v := range kobj.Slice(crd, "spec", "versions") {
		if kobj.Get(v, "storage") == true || version == "" {
			version = kobj.Str(v, "name")
		}
	}
	if group == "" || plural == "" || version == "" {
		w.note("could not read the CRD's group and versions")
		return
	}
	list, err := w.c.Dynamic.Resource(schema.GroupVersionResource{Group: group, Version: version, Resource: plural}).List(w.ctx, metav1.ListOptions{})
	if err != nil {
		w.note("could not list %s.%s", plural, group)
		return
	}
	w.b.CRDCount = len(list.Items)
	for _, it := range list.Items {
		w.add(it.Object)
	}
}

func (w *walker) collection(list map[string]any) {
	for _, it := range kobj.Slice(list, "items") {
		if o, ok := it.(map[string]any); ok {
			if kobj.Kind(o) == "" {
				o["kind"] = strings.TrimSuffix(kobj.Kind(list), "List")
			}
			w.add(o)
		}
	}
	if len(w.objs) > 0 {
		w.b.Target = Ref{Kind: kobj.Kind(w.objs[0]) + " (collection)", Namespace: kobj.Namespace(w.objs[0])}
	}
	w.b.Notes = append(w.b.Notes, "dependents of each deleted object are not counted for a collection delete")
}

// finish counts pods, PVC data and Services from the objects found.
func (w *walker) finish() {
	b := w.b
	b.Total = len(b.Objects)
	podsByNS := map[string][]map[string]any{}
	var claims []map[string]any
	for _, o := range w.objs {
		switch kobj.Kind(o) {
		case "Pod":
			if alive(o) {
				b.Pods++
				if kobj.Str(o, "status", "phase") == "Running" {
					b.Running++
				}
			}
			podsByNS[kobj.Namespace(o)] = append(podsByNS[kobj.Namespace(o)], o)
		case "PersistentVolumeClaim":
			claims = append(claims, o)
		case "PersistentVolume":
			b.PVCs = append(b.PVCs, PVC{Name: kobj.Str(o, "spec", "claimRef", "name"), Namespace: kobj.Str(o, "spec", "claimRef", "namespace"),
				Volume: kobj.Name(o), Reclaim: reclaimOf(o), StorageClass: kobj.Str(o, "spec", "storageClassName"),
				Size: kobj.Str(o, "spec", "capacity", "storage")})
		case "Service":
			if b.Target.Kind == "Service" && kobj.Name(o) == b.Target.Name {
				w.serviceDeleted(o)
			}
		}
	}
	for _, pvc := range claims {
		b.PVCs = append(b.PVCs, w.claim(pvc))
	}
	for ns, pods := range podsByNS {
		w.servicesLosing(ns, pods)
	}
	sort.Slice(b.PVCs, func(i, j int) bool { return b.PVCs[i].Namespace+b.PVCs[i].Name < b.PVCs[j].Namespace+b.PVCs[j].Name })
	if w.ctx.Err() != nil {
		b.Truncated = true
	}
}

func (w *walker) claim(o map[string]any) PVC {
	p := PVC{Namespace: kobj.Namespace(o), Name: kobj.Name(o), Volume: kobj.Str(o, "spec", "volumeName"),
		StorageClass: kobj.Str(o, "spec", "storageClassName"), Size: kobj.Str(o, "spec", "resources", "requests", "storage")}
	if p.Volume != "" {
		pv, err := w.c.Dynamic.Resource(pvGVR).Get(w.ctx, p.Volume, metav1.GetOptions{})
		if err == nil {
			p.Reclaim = reclaimOf(pv.Object)
			if s := kobj.Str(pv.Object, "spec", "capacity", "storage"); s != "" {
				p.Size = s
			}
		} else {
			w.note("could not read PersistentVolume %s", p.Volume)
		}
	} else if p.StorageClass != "" {
		if sc, err := w.c.Dynamic.Resource(scGVR).Get(w.ctx, p.StorageClass, metav1.GetOptions{}); err == nil {
			p.Reclaim = kobj.Str(sc.Object, "reclaimPolicy")
			if p.Reclaim == "" {
				p.Reclaim = "Delete" // the StorageClass default
			}
		}
	}
	pods, err := w.c.Dynamic.Resource(podGVR).Namespace(p.Namespace).List(w.ctx, metav1.ListOptions{})
	if err == nil {
		for _, pod := range pods.Items {
			for _, v := range kobj.Slice(pod.Object, "spec", "volumes") {
				if kobj.Str(v, "persistentVolumeClaim", "claimName") == p.Name {
					p.UsedBy = append(p.UsedBy, pod.GetName())
				}
			}
		}
	}
	return p
}

func reclaimOf(pv map[string]any) string {
	if r := kobj.Str(pv, "spec", "persistentVolumeReclaimPolicy"); r != "" {
		return r
	}
	return "Retain" // the API default for manually created PVs
}

// servicesLosing finds Services in ns whose every selected pod is deleted.
func (w *walker) servicesLosing(ns string, deleted []map[string]any) {
	if w.b.Target.Kind == "Namespace" {
		return // the Services go too; counted as objects
	}
	svcs, err := w.c.Dynamic.Resource(svcGVR).Namespace(ns).List(w.ctx, metav1.ListOptions{})
	if err != nil {
		w.note("could not list Services in %s", ns)
		return
	}
	pods, err := w.c.Dynamic.Resource(podGVR).Namespace(ns).List(w.ctx, metav1.ListOptions{})
	if err != nil {
		w.note("could not list pods in %s", ns)
		return
	}
	gone := map[string]bool{}
	for _, p := range deleted {
		gone[key(p)] = true
	}
	for _, s := range svcs.Items {
		sel := kobj.StringMap(s.Object, "spec", "selector")
		before, after := 0, 0
		for _, p := range pods.Items {
			if !alive(p.Object) || !kobj.Matches(sel, p.GetLabels()) {
				continue
			}
			before++
			if !gone[key(p.Object)] {
				after++
			}
		}
		if before > 0 && after == 0 {
			w.b.Services = append(w.b.Services, Service{Namespace: ns, Name: s.GetName(), Before: before, After: 0})
		}
	}
}

func (w *walker) serviceDeleted(svc map[string]any) {
	ns := kobj.Namespace(svc)
	sel := kobj.StringMap(svc, "spec", "selector")
	pods, err := w.c.Dynamic.Resource(podGVR).Namespace(ns).List(w.ctx, metav1.ListOptions{})
	if err != nil {
		w.note("could not list pods in %s", ns)
		return
	}
	n := 0
	for _, p := range pods.Items {
		if alive(p.Object) && kobj.Matches(sel, p.GetLabels()) {
			n++
		}
	}
	if n > 0 {
		w.b.Services = append(w.b.Services, Service{Namespace: ns, Name: kobj.Name(svc), Before: n, After: 0})
	}
}

func alive(pod map[string]any) bool {
	ph := kobj.Str(pod, "status", "phase")
	return ph != "Succeeded" && ph != "Failed" && kobj.Get(pod, "metadata", "deletionTimestamp") == nil
}

func refOf(o map[string]any) Ref {
	return Ref{Kind: kobj.Kind(o), Namespace: kobj.Namespace(o), Name: kobj.Name(o)}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func stringList(in []any) []string {
	var out []string
	for _, v := range in {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// propagation reads propagationPolicy from a JSON DeleteOptions body.
// Without a body (or with one we cannot read) the API server's default for
// most kinds applies: Background.
func propagation(body []byte) string {
	var o struct {
		PropagationPolicy string `json:"propagationPolicy"`
		OrphanDependents  *bool  `json:"orphanDependents"`
	}
	if json.Unmarshal(body, &o) == nil {
		if o.PropagationPolicy != "" {
			return o.PropagationPolicy
		}
		if o.OrphanDependents != nil && *o.OrphanDependents {
			return "Orphan"
		}
	}
	return "Background"
}

// Propagation is exported for the rules and the prompt.
func Propagation(body []byte) string { return propagation(body) }

// KindSummaryWithout is "Deployment 3, Pod 9, Service 3" sorted by count,
// at most n kinds, leaving out one kind (the target's own).
func (b *Blast) KindSummaryWithout(skip string, n int) string {
	type kc struct {
		k string
		c int
	}
	var list []kc
	for k, c := range b.ByKind {
		if k == skip {
			continue
		}
		list = append(list, kc{k, c})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].c != list[j].c {
			return list[i].c > list[j].c
		}
		return list[i].k < list[j].k
	})
	var parts []string
	for i, x := range list {
		if i == n {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", x.k, x.c))
	}
	return strings.Join(parts, ", ")
}
