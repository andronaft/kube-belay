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
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/deleteopts"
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
	// ReclaimUnknown is set when the claim is bound but its volume could
	// not be read: the data may or may not be deleted with it.
	ReclaimUnknown bool   `json:"reclaimUnknown,omitempty"`
	Why            string `json:"why,omitempty"` // why the reclaim policy is unknown
	// Terminating is set when the claim is already being deleted and only
	// waits (kubernetes.io/pvc-protection) for the pods that use it: when
	// this write stops them, the claim really goes.
	Terminating bool `json:"terminating,omitempty"`
}

// DataLost reports whether the volume is deleted with the claim.
func (p PVC) DataLost() bool { return p.Volume != "" && p.Reclaim == "Delete" }

// MaybeLost reports whether the volume may be deleted with the claim:
// bound, and its reclaim policy could not be read.
func (p PVC) MaybeLost() bool { return p.Volume != "" && p.ReclaimUnknown }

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
	// Incomplete is set when the walk could not see everything it looked
	// for (budget ran out, or a list was refused): objects, pods or claims
	// may be missing from the numbers.
	Incomplete bool `json:"incomplete,omitempty"`
	// ClaimsKnown is set when every PersistentVolumeClaim the delete can
	// reach was listed, so KB102 is decided, not guessed. With Incomplete
	// and !ClaimsKnown, data loss cannot be ruled out.
	ClaimsKnown bool `json:"claimsKnown,omitempty"`
}

// Calculator reads the cluster with the human's credentials.
type Calculator struct {
	Dynamic   dynamic.Interface
	Discovery discovery.DiscoveryInterface
	Budget    time.Duration // default 2s; SetBudget changes it while requests run

	budgetNS atomic.Int64
	mu       sync.Mutex
	cached   []resource
	cachedAt time.Time
}

// Parallel is how many LISTs the dependents walk runs at once.
const Parallel = 8

// PageSize and MaxItems bound each LIST: paged, and cut (and marked
// incomplete) after MaxItems objects of one type.
const (
	PageSize = 500
	MaxItems = 5000
)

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
//
// It runs in three phases, each with its own time budget, so a slow walk
// over every resource type cannot starve the facts that matter most (H3 of
// the round-1 review: the walk used up the one shared budget, the PV read
// came after it and failed, and KB102 silently disappeared):
//
//  1. the target's own facts: a claim's volume and reclaim policy, a
//     StatefulSet's claims, a CRD's instances;
//  2. the dependents walk over the namespace (owner references), with
//     priority types first and up to Parallel LISTs at a time;
//  3. what the walk found: claims reached by cascade, pods, Services.
func (c *Calculator) ForDelete(ctx context.Context, r *classify.Request, sim *simulate.Simulation) *Blast {
	budget := c.budget()
	b := &Blast{ByKind: map[string]int{}}
	w := &walker{c: c, b: b, seen: map[string]bool{}, claims: map[string]PVC{}, listedPVCs: map[string]bool{}}
	phase := func(f func()) {
		pctx, cancel := context.WithTimeout(ctx, budget)
		w.ctx = pctx
		f()
		cancel()
	}

	if r.Verb == "deletecollection" {
		items := w.collection(sim.After)
		phase(func() {
			for _, o := range items {
				if kobj.Kind(o) == "PersistentVolumeClaim" {
					w.resolveClaim(o)
				}
			}
		})
		if r.Namespace != "" && len(items) > 0 && propagation(r.Body) != "Orphan" {
			phase(func() { w.dependents(r.Namespace, items) })
		}
		phase(w.finish)
		return b
	}
	target := sim.Before
	if target == nil {
		return nil
	}
	b.Target = refOf(target)
	b.Finalizers = stringList(kobj.Slice(target, "metadata", "finalizers"))
	w.add(target)
	isNS := r.Resource == "namespaces" && r.Group == "" && r.Subresource == ""
	phase(func() {
		switch {
		case kobj.Kind(target) == "PersistentVolumeClaim":
			w.resolveClaim(target)
		case kobj.Kind(target) == "StatefulSet":
			w.statefulSetClaims(target)
		case r.Resource == "customresourcedefinitions":
			w.crd(target)
		case isNS:
			// The claims of a namespace are listed first, on their own.
			w.namespaceClaims(r.Name)
		}
	})
	phase(func() {
		switch {
		case isNS:
			w.namespace(r.Name)
		case r.Namespace != "":
			if propagation(r.Body) == "Orphan" {
				w.orphans(target)
			} else {
				w.dependents(kobj.Namespace(target), []map[string]any{target})
			}
		}
	})
	phase(w.finish)
	if r.Namespace == "" && !isNS && r.Resource != "customresourcedefinitions" && kobj.Kind(target) != "PersistentVolume" {
		// Cluster-scoped objects can own namespaced ones, and v0.1 does not
		// walk every namespace for them. Data loss can still be ruled out:
		// a cascade only reaches a claim that has an owner.
		b.Notes = append(b.Notes, "dependents of a cluster-scoped object are not counted")
		phase(func() {
			claims, ok := w.list(pvcGVR, "")
			owned := false
			for _, c := range claims {
				if len(kobj.Slice(c, "metadata", "ownerReferences")) > 0 {
					owned = true
				}
			}
			if !ok || owned {
				b.ClaimsKnown = false
				b.Incomplete = true
				b.Notes = append(b.Notes, "some PersistentVolumeClaims have owners, so a cascade from this object could reach one")
			}
		})
	}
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

// SetBudget changes the time budget of each phase (safe while requests run).
func (c *Calculator) SetBudget(d time.Duration) { c.budgetNS.Store(int64(d)) }

// BudgetFor is the time budget of one read phase.
func (c *Calculator) BudgetFor() time.Duration { return c.budget() }

func (c *Calculator) budget() time.Duration {
	if d := time.Duration(c.budgetNS.Load()); d > 0 {
		return d
	}
	if c.Budget <= 0 {
		return 2 * time.Second
	}
	return c.Budget
}

type walker struct {
	c          *Calculator
	b          *Blast
	ctx        context.Context
	seen       map[string]bool
	objs       []map[string]any
	claims     map[string]PVC  // resolved claims by namespace/name
	listedPVCs map[string]bool // namespaces whose claims were listed completely
	pvcCount   map[string]int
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
	w.b.Incomplete = true
	if errors.Is(w.ctx.Err(), context.DeadlineExceeded) {
		w.b.Truncated = true
		return
	}
	w.b.Notes = append(w.b.Notes, fmt.Sprintf(format, args...))
}

// list reads every object of one type in a namespace ("" for all), paged.
// complete is false when the list failed, ran out of time or hit MaxItems.
func (w *walker) list(gvr schema.GroupVersionResource, ns string) (items []map[string]any, complete bool) {
	opts := metav1.ListOptions{Limit: PageSize}
	for {
		if w.ctx.Err() != nil {
			w.b.Truncated, w.b.Incomplete = true, true
			return items, false
		}
		var ri dynamic.ResourceInterface = w.c.Dynamic.Resource(gvr)
		if ns != "" {
			ri = w.c.Dynamic.Resource(gvr).Namespace(ns)
		}
		l, err := ri.List(w.ctx, opts)
		if err != nil {
			where := ns
			if where == "" {
				where = "the cluster"
			}
			w.note("could not list %s in %s", gvr.Resource, where)
			return items, false
		}
		for _, it := range l.Items {
			items = append(items, it.Object)
		}
		if len(items) >= MaxItems {
			w.b.Truncated, w.b.Incomplete = true, true
			w.b.Notes = append(w.b.Notes, fmt.Sprintf("more than %d %s: stopped counting", MaxItems, gvr.Resource))
			return items, false
		}
		if l.GetContinue() == "" {
			return items, true
		}
		opts.Continue = l.GetContinue()
	}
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

// priority types are listed first: the ones that carry data, pods or
// traffic, and the usual owners of pods.
var priority = map[string]int{"persistentvolumeclaims": 1, "pods": 2, "statefulsets": 3, "replicasets": 4, "deployments": 5,
	"daemonsets": 6, "jobs": 7, "cronjobs": 8, "services": 9}

// inNamespace lists every listable object in a namespace, priority types
// first, up to Parallel LISTs at a time.
func (w *walker) inNamespace(ns string) []map[string]any {
	var res []resource
	for _, r := range w.resources() {
		if r.namespaced {
			res = append(res, r)
		}
	}
	sort.SliceStable(res, func(i, j int) bool {
		pi, pj := priority[res[i].gvr.Resource], priority[res[j].gvr.Resource]
		if pi == 0 {
			pi = 100
		}
		if pj == 0 {
			pj = 100
		}
		return pi < pj
	})
	type result struct {
		res      resource
		items    []map[string]any
		complete bool
	}
	results := make([]result, len(res))
	var mu sync.Mutex
	sem := make(chan struct{}, Parallel)
	var wg sync.WaitGroup
	for i, r := range res {
		if priority[r.gvr.Resource] > 0 {
			// Priority types one after another, before the rest starts.
			items, ok := w.listLocked(&mu, r.gvr, ns)
			results[i] = result{r, items, ok}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, r resource) {
			defer wg.Done()
			defer func() { <-sem }()
			items, ok := w.listLocked(&mu, r.gvr, ns)
			results[i] = result{r, items, ok}
		}(i, r)
	}
	wg.Wait()
	var all []map[string]any
	for _, r := range results {
		if r.res.gvr.Resource == "persistentvolumeclaims" && r.res.gvr.Group == "" && r.complete {
			w.listedPVCs[ns] = true
			if w.pvcCount == nil {
				w.pvcCount = map[string]int{}
			}
			w.pvcCount[ns] = len(r.items)
		}
		for _, o := range r.items {
			if kobj.Kind(o) == "" {
				o["kind"] = r.res.kind
			}
			all = append(all, o)
		}
	}
	return all
}

// listLocked is list with the walker's shared fields guarded.
func (w *walker) listLocked(mu *sync.Mutex, gvr schema.GroupVersionResource, ns string) ([]map[string]any, bool) {
	// list only touches w.b through note and the flags; guard them.
	sub := &walker{c: w.c, b: &Blast{}, ctx: w.ctx}
	items, ok := sub.list(gvr, ns)
	mu.Lock()
	defer mu.Unlock()
	if sub.b.Truncated {
		w.b.Truncated = true
	}
	if sub.b.Incomplete {
		w.b.Incomplete = true
	}
	w.b.Notes = append(w.b.Notes, sub.b.Notes...)
	return items, ok
}

func (w *walker) namespace(ns string) {
	for _, o := range w.inNamespace(ns) {
		w.add(o)
	}
}

// namespaceClaims resolves every claim of a namespace before the walk.
func (w *walker) namespaceClaims(ns string) {
	items, ok := w.list(pvcGVR, ns)
	for _, o := range items {
		o["kind"] = "PersistentVolumeClaim"
		w.resolveClaim(o)
	}
	if ok {
		w.listedPVCs[ns] = true
		if w.pvcCount == nil {
			w.pvcCount = map[string]int{}
		}
		w.pvcCount[ns] = len(items)
	}
}

// dependents adds everything that owner references tie to the roots,
// transitively.
func (w *walker) dependents(ns string, roots []map[string]any) {
	all := w.inNamespace(ns)
	children := map[string][]map[string]any{}
	for _, o := range all {
		for _, ow := range kobj.Slice(o, "metadata", "ownerReferences") {
			if uid := kobj.Str(ow, "uid"); uid != "" {
				children[uid] = append(children[uid], o)
			}
		}
	}
	var queue []string
	for _, r := range roots {
		queue = append(queue, kobj.UID(r))
	}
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
	w.b.ClaimsKnown = true // nothing is deleted with it but the target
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
	list, _ := w.list(pvcGVR, ns)
	for _, vct := range kobj.Slice(sts, "spec", "volumeClaimTemplates") {
		prefix := kobj.Name(vct) + "-" + name + "-"
		for _, o := range list {
			rest, ok := strings.CutPrefix(kobj.Name(o), prefix)
			if ok && rest != "" && strings.Trim(rest, "0123456789") == "" {
				o["kind"] = "PersistentVolumeClaim"
				w.add(o)
				w.resolveClaim(o)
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
	list, _ := w.list(schema.GroupVersionResource{Group: group, Version: version, Resource: plural}, "")
	w.b.CRDCount = len(list)
	for _, o := range list {
		w.add(o)
	}
}

func (w *walker) collection(list map[string]any) []map[string]any {
	var items []map[string]any
	for _, it := range kobj.Slice(list, "items") {
		if o, ok := it.(map[string]any); ok {
			if kobj.Kind(o) == "" {
				o["kind"] = strings.TrimSuffix(kobj.Kind(list), "List")
			}
			w.add(o)
			items = append(items, o)
		}
	}
	if len(w.objs) > 0 {
		w.b.Target = Ref{Kind: kobj.Kind(w.objs[0]) + " (collection)", Namespace: kobj.Namespace(w.objs[0])}
	}
	return items
}

// finish counts pods, PVC data and Services from the objects found.
func (w *walker) finish() {
	b := w.b
	b.Total = len(b.Objects)
	podsByNS := map[string][]map[string]any{}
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
			w.resolveClaim(o)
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
	for _, o := range w.objs {
		if kobj.Kind(o) == "PersistentVolumeClaim" {
			b.PVCs = append(b.PVCs, w.claims[kobj.Namespace(o)+"/"+kobj.Name(o)])
		}
	}
	for ns, pods := range podsByNS {
		w.servicesLosing(ns, pods)
		if b.Target.Kind != "Namespace" {
			w.pendingClaims(ns, pods)
		}
	}
	sort.Slice(b.PVCs, func(i, j int) bool { return b.PVCs[i].Namespace+b.PVCs[i].Name < b.PVCs[j].Namespace+b.PVCs[j].Name })
	if w.ctx.Err() != nil {
		b.Truncated, b.Incomplete = true, true
	}
	// Claims are known when nothing was missed, or when the claims of the
	// namespace were listed completely and there are none (a cascade can
	// only reach a claim that exists), or when the delete is of a
	// namespace whose claims were all listed and resolved.
	ns := b.Target.Namespace
	if b.Target.Kind == "Namespace" {
		ns = b.Target.Name
	}
	switch {
	case !b.Incomplete:
		b.ClaimsKnown = true
	case w.listedPVCs[ns] && w.pvcCount[ns] == 0:
		b.ClaimsKnown = true
	case b.Target.Kind == "Namespace" && w.listedPVCs[ns]:
		b.ClaimsKnown = true
	}
}

// resolveClaim reads what deleting a claim does to its volume, once.
func (w *walker) resolveClaim(o map[string]any) {
	k := kobj.Namespace(o) + "/" + kobj.Name(o)
	if _, done := w.claims[k]; done {
		return
	}
	w.claims[k] = w.claim(o)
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
			p.ReclaimUnknown = true
			p.Why = "could not read PersistentVolume " + p.Volume
			w.b.Incomplete = true
		}
	} else if p.StorageClass != "" {
		if sc, err := w.c.Dynamic.Resource(scGVR).Get(w.ctx, p.StorageClass, metav1.GetOptions{}); err == nil {
			p.Reclaim = kobj.Str(sc.Object, "reclaimPolicy")
			if p.Reclaim == "" {
				p.Reclaim = "Delete" // the StorageClass default
			}
		}
	}
	pods, _ := w.list(podGVR, p.Namespace)
	for _, pod := range pods {
		for _, v := range kobj.Slice(pod, "spec", "volumes") {
			if kobj.Str(v, "persistentVolumeClaim", "claimName") == p.Name {
				p.UsedBy = append(p.UsedBy, kobj.Name(pod))
			}
		}
	}
	return p
}

// pendingClaims adds the claims of ns that are already being deleted and
// wait only for pods this delete stops: the pvc-protection finalizer keeps
// such a claim while a pod uses it, and stopping the last one is what
// really deletes it and, with reclaim policy Delete, its volume (proven on
// kind: `delete statefulset db` destroyed data-db-1, whose delete had been
// waiting for pod db-1, and the prompt did not name it).
func (w *walker) pendingClaims(ns string, deleted []map[string]any) {
	claims, ok := w.list(pvcGVR, ns)
	if !ok {
		return
	}
	var pending []map[string]any
	for _, c := range claims {
		c["kind"] = "PersistentVolumeClaim"
		if kobj.Get(c, "metadata", "deletionTimestamp") != nil && !w.seen[key(c)] {
			pending = append(pending, c)
		}
	}
	if len(pending) == 0 {
		return
	}
	pods, ok := w.list(podGVR, ns)
	if !ok {
		return
	}
	gone := map[string]bool{}
	for _, p := range deleted {
		gone[key(p)] = true
	}
	for _, c := range pending {
		users, left := 0, 0
		for _, p := range pods {
			if ph := kobj.Str(p, "status", "phase"); ph == "Succeeded" || ph == "Failed" {
				continue
			}
			for _, v := range kobj.Slice(p, "spec", "volumes") {
				if kobj.Str(v, "persistentVolumeClaim", "claimName") == kobj.Name(c) {
					users++
					if !gone[key(p)] {
						left++
					}
					break
				}
			}
		}
		if users > 0 && left == 0 {
			pvc := w.claim(c)
			pvc.Terminating = true
			w.b.PVCs = append(w.b.PVCs, pvc)
		}
	}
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
	svcs, ok := w.list(svcGVR, ns)
	if !ok {
		return
	}
	pods, ok := w.list(podGVR, ns)
	if !ok {
		return
	}
	gone := map[string]bool{}
	for _, p := range deleted {
		gone[key(p)] = true
	}
	for _, s := range svcs {
		sel := kobj.StringMap(s, "spec", "selector")
		before, after := 0, 0
		for _, p := range pods {
			if !alive(p) || !kobj.Matches(sel, kobj.StringMap(p, "metadata", "labels")) {
				continue
			}
			before++
			if !gone[key(p)] {
				after++
			}
		}
		if before > 0 && after == 0 {
			w.b.Services = append(w.b.Services, Service{Namespace: ns, Name: kobj.Name(s), Before: before, After: 0})
		}
	}
}

func (w *walker) serviceDeleted(svc map[string]any) {
	ns := kobj.Namespace(svc)
	sel := kobj.StringMap(svc, "spec", "selector")
	pods, _ := w.list(podGVR, ns)
	n := 0
	for _, p := range pods {
		if alive(p) && kobj.Matches(sel, kobj.StringMap(p, "metadata", "labels")) {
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

// propagation reads propagationPolicy from the DeleteOptions body.
func propagation(body []byte) string { return deleteopts.PropagationPolicy(body) }

// Propagation is exported for the rules and the prompt.
func Propagation(body []byte) string { return propagation(body) }

// KindSummaryWithout is "Deployment 3, Pod 9, Service 3" sorted by count,
// at most n kinds, leaving out one kind (the target's own).
// OthersSummary is the kinds of the objects deleted with the target (the
// target itself not counted), as KindSummaryWithout.
func (b *Blast) OthersSummary(n int) string {
	c := *b
	c.ByKind = map[string]int{}
	for k, v := range b.ByKind {
		c.ByKind[k] = v
	}
	if c.ByKind[b.Target.Kind] > 0 {
		c.ByKind[b.Target.Kind]--
		if c.ByKind[b.Target.Kind] == 0 {
			delete(c.ByKind, b.Target.Kind)
		}
	}
	return c.KindSummaryWithout("", n)
}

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
