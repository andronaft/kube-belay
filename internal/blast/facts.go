package blast

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// Facts the rules for updates need from the live cluster, read with the
// person's credentials and reads only: what a StatefulSet scale-down stops
// and deletes, which autoscaler owns a workload's replicas, how many pods a
// selector picks.

var (
	stsGVR = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}
	hpaGVR = schema.GroupVersionResource{Group: "autoscaling", Version: "v2", Resource: "horizontalpodautoscalers"}
)

// ScaleDown is what scaling a StatefulSet down does. A StatefulSet stops
// its highest ordinals, and with persistentVolumeClaimRetentionPolicy
// whenScaled Delete its controller deletes their claims (proven on kind:
// scale 3 → 2 deleted claim data-db-2 and its volume, and the prompt said
// "no known risk").
type ScaleDown struct {
	Name string `json:"name"`
	From int64  `json:"from"`
	To   int64  `json:"to"`
	// Pods are the pods that stop, lowest ordinal first (at most MaxNamed).
	Pods []string `json:"pods,omitempty"`
	// Claims are the existing claims of those pods.
	Claims []PVC `json:"claims,omitempty"`
	// ClaimsDeleted is whenScaled Delete: the controller deletes Claims.
	ClaimsDeleted bool `json:"claimsDeleted,omitempty"`
	// Unknown says why the claims could not be read ("" when they were).
	Unknown string `json:"unknown,omitempty"`
}

// MaxNamed is how many pods of a scale-down are looked at one by one.
const MaxNamed = 200

// ForStatefulSetScale works out what scaling StatefulSet ns/name from
// `from` to `to` replicas stops and deletes. sts is the StatefulSet as
// stored now; nil reads it (a write to /scale only carries a Scale).
func (c *Calculator) ForStatefulSetScale(ctx context.Context, ns, name string, sts map[string]any, from, to int64) *ScaleDown {
	if to >= from || to < 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	sd := &ScaleDown{Name: name, From: from, To: to}
	if sts == nil {
		o, err := c.Dynamic.Resource(stsGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			sd.Unknown = "could not read StatefulSet " + name
			return sd
		}
		sts = o.Object
	}
	start, _ := kobj.Int(sts, "spec", "ordinals", "start")
	lo, hi := start+to, start+from
	if hi-lo > MaxNamed {
		sd.Unknown = fmt.Sprintf("more than %d pods stop; only the first %d were looked at", MaxNamed, MaxNamed)
		hi = lo + MaxNamed
	}
	for i := lo; i < hi; i++ {
		sd.Pods = append(sd.Pods, fmt.Sprintf("%s-%d", name, i))
	}
	sd.ClaimsDeleted = kobj.Str(sts, "spec", "persistentVolumeClaimRetentionPolicy", "whenScaled") == "Delete"
	templates := kobj.Slice(sts, "spec", "volumeClaimTemplates")
	if len(templates) == 0 {
		return sd
	}
	w := &walker{c: c, b: &Blast{}, ctx: ctx, claims: map[string]PVC{}}
	list, ok := w.list(pvcGVR, ns)
	if !ok {
		sd.Unknown = "could not list the PersistentVolumeClaims of " + ns
		return sd
	}
	byName := map[string]map[string]any{}
	for _, o := range list {
		byName[kobj.Name(o)] = o
	}
	for i := lo; i < hi; i++ {
		for _, vct := range templates {
			o := byName[fmt.Sprintf("%s-%s-%d", kobj.Name(vct), name, i)]
			if o == nil {
				continue
			}
			p := w.claim(o)
			p.Terminating = kobj.Get(o, "metadata", "deletionTimestamp") != nil
			sd.Claims = append(sd.Claims, p)
		}
	}
	if w.b.Incomplete && sd.Unknown == "" {
		sd.Unknown = "could not read every volume"
	}
	return sd
}

// Autoscaler is a HorizontalPodAutoscaler that sets a workload's replicas.
type Autoscaler struct {
	Name string `json:"name"`
	Min  int64  `json:"min"`
	Max  int64  `json:"max"`
}

// Autoscalers lists the HorizontalPodAutoscalers in ns whose target is the
// workload kind/name. ok is false when they could not be listed in full
// (an error, or more than one page: the first page's matches are still
// returned).
func (c *Calculator) Autoscalers(ctx context.Context, ns, kind, name string) (out []Autoscaler, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	l, err := c.Dynamic.Resource(hpaGVR).Namespace(ns).List(ctx, metav1.ListOptions{Limit: PageSize})
	if err != nil {
		return nil, false
	}
	for _, it := range l.Items {
		h := it.Object
		if !strings.EqualFold(kobj.Str(h, "spec", "scaleTargetRef", "kind"), kind) || kobj.Str(h, "spec", "scaleTargetRef", "name") != name {
			continue
		}
		lo, set := kobj.Int(h, "spec", "minReplicas")
		if !set {
			lo = 1
		}
		hi, _ := kobj.Int(h, "spec", "maxReplicas")
		out = append(out, Autoscaler{Name: kobj.Name(h), Min: lo, Max: hi})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	// More than one page: an autoscaler that is not listed could target it.
	return out, l.GetContinue() == ""
}

// Selected is the pods a label selector picks in a namespace.
type Selected struct {
	Namespace string `json:"ns"`
	Pods      int    `json:"pods"`  // pods that are not finished
	All       bool   `json:"all"`   // the selector is empty: every pod of the namespace
	Known     bool   `json:"known"` // false when the pods could not be listed or the selector not read
}

// PodsSelected counts the pods of ns a metav1.LabelSelector (as decoded
// JSON) picks. An empty or absent selector picks every pod, as it does in a
// NetworkPolicy's podSelector and a policy/v1 PodDisruptionBudget.
func (c *Calculator) PodsSelected(ctx context.Context, ns string, selector map[string]any) *Selected {
	s := &Selected{Namespace: ns, All: len(kobj.Map(selector, "matchLabels")) == 0 && len(kobj.Slice(selector, "matchExpressions")) == 0}
	var ls metav1.LabelSelector
	if b, err := json.Marshal(selector); err != nil || json.Unmarshal(b, &ls) != nil {
		return s
	}
	sel, err := metav1.LabelSelectorAsSelector(&ls)
	if err != nil {
		return s
	}
	ctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()
	w := &walker{c: c, b: &Blast{}, ctx: ctx}
	pods, ok := w.list(podGVR, ns)
	if !ok {
		return s
	}
	for _, p := range pods {
		if alive(p) && sel.Matches(labels.Set(kobj.StringMap(p, "metadata", "labels"))) {
			s.Pods++
		}
	}
	s.Known = true
	return s
}
