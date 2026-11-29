package consequence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Quiet mode (serve --policy quiet) lets a write through without a prompt
// only when the dry run, compared with the stored object, is recognised as
// exactly one of three changes, and nothing else in the object changed. A
// write never passes because no rule fired: it passes because its whole
// diff was recognised. Everything here says no unless it can say yes.

// Quiet shapes.
const (
	ShapeAnnotation = "annotation" // a plain annotation added, changed or removed
	ShapeScaleUp    = "scale-up"   // more replicas on a Deployment no autoscaler targets
	ShapeImageTag   = "image-tag"  // one pinned tag of the same repository to another
)

// QuietValue is one changed field of a quiet write, old and new in full.
type QuietValue struct {
	Path string `json:"path"`
	Old  string `json:"old,omitempty"`
	New  string `json:"new,omitempty"`
	// Gone and Added say that the field was removed or is new.
	Gone  bool `json:"gone,omitempty"`
	Added bool `json:"added,omitempty"`
}

// QuietVerdict is what quiet mode makes of one write.
type QuietVerdict struct {
	// Shape is set when the write passes quietly: which of the changes it
	// is.
	Shape string
	// What is the change in words, for the serve line and the log
	// ("image tag nginx:1.25 → nginx:1.26").
	What string
	// Values are the changed fields, uncut.
	Values []QuietValue
	// Why says why it is asked ("" when it passes).
	Why string
}

// Pass reports whether the write passes quietly.
func (v QuietVerdict) Pass() bool { return v.Shape != "" }

// asks is the verdict "asked, because …"; the text holds names from the
// agent and the cluster, so it is made visible and cut.
func asks(format string, args ...any) QuietVerdict {
	return QuietVerdict{Why: safeText(fmt.Sprintf(format, args...), 300)}
}

// LastApplied is kubectl's record of the last applied manifest.
const LastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// ScaleUpMaxFactor and ScaleUpMaxStep bound quiet scale ups of one
// Deployment in one serve session, against the replicas first seen: at
// most twice as many, and at most ten more, in total. Limits kube-belay
// chose, not a proof.
const (
	ScaleUpMaxFactor = 2
	ScaleUpMaxStep   = 10
)

// Quiet decides whether a simulated write passes in quiet mode. in is the
// input the rules saw (the autoscalers, the scale base and target for a
// scale up), findings what they found.
func Quiet(in *Input, findings []Finding) QuietVerdict {
	r, sim := in.Req, in.Sim
	switch {
	case r == nil || sim == nil:
		return asks("nothing is known about it")
	case r.Class != classify.Write:
		return asks("it is not a plain write (%s)", r.Class)
	case r.Verb != "patch" && r.Verb != "update":
		return asks("quiet mode covers changes to existing objects only, and this is a %s", r.Verb)
	case r.Aggregated != "":
		return asks("it goes to an aggregated API, whose dry run kube-belay does not trust")
	case r.Subresource != "" && r.Subresource != "scale":
		return asks("it writes the subresource /%s", r.Subresource)
	case r.Namespace == "":
		return asks("the object is not in a namespace")
	case SystemNamespace(r.Namespace):
		return asks("namespace %s belongs to the cluster or its tooling", r.Namespace)
	case !named(in.QuietNamespaces, r.Namespace):
		return asks("namespace %s is not one you named with --quiet-namespace", r.Namespace)
	case unsafeQuery(r.RawQuery) != "":
		// Review round 7: with ?timeout=1ms the API server answered 504 and
		// stored the write anyway.
		return asks("the request carries the query parameter %s", unsafeQuery(r.RawQuery))
	case sim.Err != nil || sim.Untrusted:
		return asks("the dry run did not finish")
	case sim.Rejected != nil:
		return asks("the API server refused it in the dry run")
	case sim.Before == nil || sim.After == nil || r.Creates:
		return asks("it would create an object")
	}
	body, why := quietBody(r)
	if why != "" {
		return asks("%s", why)
	}
	// The dry run must have run on the object kube-belay read and compares
	// with: a dry run answers with the stored resourceVersion.
	if rv := kobj.Str(sim.After, "metadata", "resourceVersion"); rv == "" || rv != sim.BeforeRV {
		return asks("the object changed between kube-belay's read and its dry run")
	}
	if kobj.Get(sim.Before, "metadata", "deletionTimestamp") != nil {
		return asks("the object is being deleted")
	}
	for _, f := range findings {
		if len(f.Possible) > 0 {
			return asks("kube-belay could not check everything (%s)", f.ID)
		}
		if f.Severity.Rank() > Info.Rank() {
			return asks("%s fired (%s)", f.ID, f.Severity)
		}
	}
	if why := ownersChange(sim.Before, sim.After); why != "" {
		return asks("%s", why)
	}
	gr := r.GroupResource()
	b, a := quietCopy(sim.Before, gr, r.Subresource), quietCopy(sim.After, gr, r.Subresource)
	var paths []qpath
	qdiff(b, a, nil, &paths)
	if len(paths) == 0 {
		return asks("kube-belay sees no change it can name")
	}
	// kubectl apply's record of the manifest may change along with the
	// shape, by the same fields to the same values; nothing else.
	var la *qpath
	rest := paths[:0:0]
	for i := range paths {
		if paths[i].is("metadata", "annotations", LastApplied) {
			la = &paths[i]
			continue
		}
		rest = append(rest, paths[i])
	}
	if len(rest) == 0 {
		return asks("only kubectl's last-applied record changes")
	}
	// Every value the body sends must be one the write changes: a body that
	// also sends the current value of another field would put it back if
	// someone changed it between the dry run and the write (review round 2:
	// a person's privileged: false undone by an "annotation" write).
	if why := bodyOnlyChanges(r, body, sim.Before, sim.After, sim.BeforeRV, paths); why != "" {
		return asks("%s", why)
	}
	v := shapeOf(in, gr, rest, findings)
	if !v.Pass() {
		return v
	}
	if la != nil {
		if why := lastAppliedFollows(sim.Before, sim.After, rest); why != "" {
			return asks("%s", why)
		}
	}
	for _, p := range rest {
		ov, ook := qget(sim.Before, p)
		nv, nok := qget(sim.After, p)
		v.Values = append(v.Values, QuietValue{Path: p.String(), Old: valueText(ov), New: valueText(nv), Gone: ook && !nok, Added: nok && !ook})
	}
	return v
}

func valueText(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// QuietStoredDiffers compares what the API server stored for a quiet write
// with the dry run's answer it was let through on, without the same fields
// as Quiet (resourceVersion, generation, managedFields, status where the
// write cannot change it). It returns "" when they agree, else the first
// differing fields.
func QuietStoredDiffers(r *classify.Request, dryRun, stored map[string]any) string {
	if stored == nil || kobj.Kind(stored) == "Status" {
		return "the answer is not the object"
	}
	gr := r.GroupResource()
	var paths []qpath
	qdiff(quietCopy(dryRun, gr, r.Subresource), quietCopy(stored, gr, r.Subresource), nil, &paths)
	if len(paths) == 0 {
		return ""
	}
	// The stored values, quoted and cut, not only the field names (review
	// round 4: a webhook that mutated only real writes).
	var parts []string
	for i, p := range paths {
		if i == 4 {
			parts = append(parts, fmt.Sprintf("and %d more", len(paths)-4))
			break
		}
		dv, dok := qget(dryRun, p)
		sv, sok := qget(stored, p)
		show := func(v any, ok bool) string {
			if !ok {
				return "(none)"
			}
			return strconv.Quote(safeText(valueText(v), 120))
		}
		parts = append(parts, fmt.Sprintf("%s: dry run %s, stored %s", p.String(), show(dv, dok), show(sv, sok)))
	}
	return "it differs in " + strings.Join(parts, "; ")
}

// quietBody reads the body of a patch quiet mode may judge, or says why it
// asks. The decision is made on the dry run, and the same bytes are sent
// after it; in between, the cluster can change, so only bodies that set
// literal values pass:
//
//   - a JSON patch asks: its operations act on what is stored when it
//     arrives (round 1 of the review: a copy from an annotation into the
//     image);
//   - an update (PUT) and a server-side apply ask: their body sends every
//     field it holds, so a field someone changed in between is put back
//     (round 2: an apply with --force-conflicts took a field back);
//   - a strategic merge patch asks for every $-directive except
//     $setElementOrder/<list> whose entries carry only the merge key name:
//     on the API server it takes no value from the stored object and
//     deletes nothing (round 2), and kubectl set image sends it;
//   - a merge patch and a strategic merge patch without other directives
//     may pass, if bodyOnlyChanges agrees.
func quietBody(r *classify.Request) (map[string]any, string) {
	ct := r.ContentType
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(strings.ToLower(ct))
	if r.Verb == "update" {
		return nil, "an update sends the whole object, so it would put back any field changed since the dry run"
	}
	var body map[string]any
	switch ct {
	case "application/merge-patch+json":
	case "application/strategic-merge-patch+json":
	case "application/json-patch+json":
		return nil, "a JSON patch: its operations act on what is stored when it arrives (copy, move, test, indexes), not only on what was dry-run"
	case "application/apply-patch+yaml", "application/apply-patch+cbor":
		return nil, "a server-side apply sends every field its manager owns, so it would put back any field changed since the dry run"
	default:
		return nil, "a patch of type " + ct + ", which kube-belay does not read"
	}
	if json.Unmarshal(r.Body, &body) != nil || body == nil {
		return nil, "a patch whose body kube-belay cannot read"
	}
	if duplicateKeys(r.Body) {
		return nil, "a patch that repeats a key (which value counts is up to the reader)"
	}
	if ct == "application/strategic-merge-patch+json" {
		if d := directive(body); d != "" {
			return nil, "a strategic merge patch with the directive " + d + ", which acts on what is stored when it arrives"
		}
	} else if d := anyDollar(body); d != "" {
		return nil, "a merge patch with the key " + d
	}
	return body, ""
}

// sameNames reports whether two lists hold entries with the same names in
// the same order.
func sameNames(a, b any) bool {
	la, _ := a.([]any)
	lb, _ := b.([]any)
	if len(la) != len(lb) {
		return false
	}
	for i := range la {
		if kobj.Str(la[i], "name") != kobj.Str(lb[i], "name") {
			return false
		}
	}
	return true
}

// Condition returns the body a quiet write is dry-run and forwarded with:
// the agent's merge or strategic merge patch with metadata.resourceVersion
// set to rv, the resourceVersion of the object kube-belay read, so that the
// API server refuses it (409) if the object changed after that read
// (review round 3: the person's own image fix, stored in the few
// milliseconds between the dry run and the write, was overwritten). The
// same bytes are dry-run, judged and sent. A body that already carries a
// resourceVersion keeps it only when it is rv.
func Condition(body []byte, rv string) ([]byte, string) {
	if rv == "" {
		return nil, "kube-belay has no resourceVersion to make the write conditional on"
	}
	if !utf8.Valid(body) {
		// Encoding it again would replace the bytes: what is sent would not
		// be what the agent wrote.
		return nil, "a patch whose body is not valid UTF-8"
	}
	var o map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // numbers go out as written, not through a float
	if dec.Decode(&o) != nil || o == nil || dec.More() {
		return nil, "a patch whose body kube-belay cannot read"
	}
	md, ok := o["metadata"].(map[string]any)
	if o["metadata"] != nil && !ok {
		return nil, "a patch whose metadata is not an object"
	}
	if md == nil {
		md = map[string]any{}
		o["metadata"] = md
	}
	if cur, has := md["resourceVersion"]; has {
		if s, _ := cur.(string); s != rv {
			return nil, "the body carries a resourceVersion other than the one kube-belay read"
		}
	}
	md["resourceVersion"] = rv
	b, err := json.Marshal(o)
	if err != nil {
		return nil, "kube-belay could not write the conditioned body"
	}
	return b, ""
}

// duplicateKeys reports whether a JSON document repeats a key in one
// object (which value counts is up to the reader: asked).
func duplicateKeys(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return true
		}
		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{':
				seen := map[string]bool{}
				for dec.More() {
					kt, err := dec.Token()
					if err != nil {
						return true
					}
					k, _ := kt.(string)
					if seen[k] {
						return true
					}
					seen[k] = true
					if walk() {
						return true
					}
				}
				_, err := dec.Token()
				return err != nil
			case '[':
				for dec.More() {
					if walk() {
						return true
					}
				}
				_, err := dec.Token()
				return err != nil
			}
		}
		return false
	}
	return walk()
}

// directive is the first $-key in a strategic merge patch that is not an
// allowed $setElementOrder ("" for none).
func directive(v any) string {
	switch c := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(c))
		for k := range c {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.HasPrefix(k, "$") {
				if strings.HasPrefix(k, "$setElementOrder/") && len(k) > len("$setElementOrder/") && orderOnly(c[k]) {
					continue
				}
				return k
			}
			if d := directive(c[k]); d != "" {
				return d
			}
		}
	case []any:
		for _, e := range c {
			if d := directive(e); d != "" {
				return d
			}
		}
	}
	return ""
}

// orderOnly reports whether a $setElementOrder list holds only entries
// with the merge key name and nothing else.
func orderOnly(v any) bool {
	l, ok := v.([]any)
	if !ok {
		return false
	}
	for _, e := range l {
		m, ok := e.(map[string]any)
		if !ok || len(m) != 1 {
			return false
		}
		if _, ok := m["name"].(string); !ok {
			return false
		}
	}
	return true
}

// anyDollar is the first key starting with $ anywhere ("" for none).
func anyDollar(v any) string {
	switch c := v.(type) {
	case map[string]any:
		for k, x := range c {
			if strings.HasPrefix(k, "$") {
				return k
			}
			if d := anyDollar(x); d != "" {
				return d
			}
		}
	case []any:
		for _, e := range c {
			if d := anyDollar(e); d != "" {
				return d
			}
		}
	}
	return ""
}

// bodyOnlyChanges says why a patch body sends a value the dry run does not
// change ("" when every value it sends is changed). Each leaf of the body
// is mapped to its path in the object: maps key by key; in a strategic
// merge patch, an entry of spec.template.spec.containers or
// initContainers by its merge key name (the name itself is the address,
// not a value); every other list, and every null, is a leaf as a whole.
// $setElementOrder lists send no value.
func bodyOnlyChanges(r *classify.Request, body, before, after map[string]any, readRV string, changed []qpath) string {
	strategic := strings.HasPrefix(strings.ToLower(r.ContentType), "application/strategic-merge-patch+json")
	want := map[string]bool{}
	for _, p := range changed {
		want[p.key()] = true
	}
	var leaves []qpath
	why := ""
	var walk func(v any, path qpath)
	walk = func(v any, path qpath) {
		if why != "" {
			return
		}
		switch c := v.(type) {
		case map[string]any:
			for k, x := range c {
				if strategic && strings.HasPrefix(k, "$setElementOrder/") {
					// Only for a list the patch also sends entries of, and
					// only when the dry run keeps that list's order (review
					// round 3: $setElementOrder/initContainers, a list the
					// patch did not otherwise touch, put back an order the
					// person had changed).
					list := strings.TrimPrefix(k, "$setElementOrder/")
					sent, _ := c[list].([]any)
					lp := append(append(qpath{}, path...), list)
					if len(sent) == 0 {
						why = k + " for a list the patch sends no entries of"
						return
					}
					b, _ := qget(before, lp)
					a, _ := qget(after, lp)
					if !sameNames(b, a) {
						why = k + " changes the order of " + lp.String()
						return
					}
					continue
				}
				p := append(append(qpath{}, path...), k)
				if p.is("metadata", "resourceVersion") {
					// A precondition, not a value: only the one kube-belay
					// read (it adds it itself, see Condition).
					if rv, _ := x.(string); rv == "" || rv != readRV {
						why = "the body carries a resourceVersion other than the one kube-belay read"
						return
					}
					continue
				}
				walk(x, p)
			}
		case []any:
			if strategic && len(path) == 4 && path[0] == "spec" && path[1] == "template" && path[2] == "spec" && (path[3] == "containers" || path[3] == "initContainers") {
				stored, _ := qget(after, path)
				list, _ := stored.([]any)
				names := map[string]bool{}
				for _, e := range c {
					m, ok := e.(map[string]any)
					name, _ := m["name"].(string)
					if !ok || name == "" {
						why = "an entry of " + path.String() + " without a name"
						return
					}
					if names[name] {
						why = "two entries of " + path.String() + " named " + name
						return
					}
					names[name] = true
					idx := -1
					for i, x := range list {
						if kobj.Str(x, "name") == name {
							idx = i
						}
					}
					if idx < 0 {
						why = "an entry of " + path.String() + " that the dry run does not have"
						return
					}
					for k, x := range m {
						if k == "name" {
							continue
						}
						walk(x, append(append(qpath{}, path...), strconv.Itoa(idx), k))
					}
				}
				return
			}
			leaves = append(leaves, append(qpath{}, path...))
		default:
			leaves = append(leaves, append(qpath{}, path...))
		}
	}
	walk(body, nil)
	if why != "" {
		return why
	}
	if len(leaves) == 0 {
		return "the body sends no value"
	}
	for _, l := range leaves {
		if !want[l.key()] {
			return "the body also sends " + l.String() + ", which this write does not change; if someone changed it since the dry run, the write would put the old value back"
		}
	}
	return ""
}

// shapeOf recognises the changed paths as one shape.
func shapeOf(in *Input, gr string, paths []qpath, findings []Finding) QuietVerdict {
	r, before, after := in.Req, in.Sim.Before, in.Sim.After
	allowed := map[string]bool{}
	var v QuietVerdict
	switch {
	case all(paths, func(p qpath) bool { return len(p) == 3 && p[0] == "metadata" && p[1] == "annotations" }):
		if r.Subresource != "" || !annotatedKinds[gr] {
			return asks("annotations are quiet only on Deployments and StatefulSets")
		}
		var keys []string
		for _, p := range paths {
			if why := QuietAnnotation(p[2], in.AnnotationDomains); why != "" {
				return asks("annotation %s %s", p[2], why)
			}
			if v, ok := qget(after, p); ok {
				if s, _ := v.(string); textsafe.Visible(s) != s {
					// kubectl describe and rollout history print it raw
					// (review round 3: terminal escapes in change-cause).
					return asks("annotation %s has control or invisible characters in its value", p[2])
				}
			}
			keys = append(keys, p[2])
		}
		v = QuietVerdict{Shape: ShapeAnnotation, What: "annotation " + strings.Join(keys, ", ")}
	case len(paths) == 1 && paths[0].is("spec", "replicas"):
		if gr != "apps/deployments" {
			return asks("a quiet scale up is for Deployments only (a StatefulSet adds members and volumes)")
		}
		from, ok1 := kobj.Int(before, "spec", "replicas")
		to, ok2 := kobj.Int(after, "spec", "replicas")
		// The bound is against the lower of the replicas the session first
		// saw and those of now (review round 2: after an approved 11 → 1,
		// 1 → 20 passed against 11).
		base := in.ScaleBase
		if base == 0 || from < base {
			base = from
		}
		d := before
		if r.Subresource == "scale" {
			d = in.ScaleTarget
		}
		switch {
		case !ok1 || !ok2:
			return asks("the replicas could not be read")
		case to <= from:
			return asks("replicas do not go up (%d → %d)", from, to)
		case !in.AutoscalersRead:
			return asks("the HorizontalPodAutoscalers could not be read, so one may own these replicas")
		case len(in.Autoscalers) > 0:
			return asks("HorizontalPodAutoscaler %s targets it", in.Autoscalers[0].Name)
		case from < 1 || base < 1:
			return asks("the Deployment was scaled to 0; starting it again is asked")
		case from < 2:
			// With ×2, the only quiet step from 1 is 1 → 2: exactly the case of
			// an application that must run once (review round 5).
			return asks("the Deployment runs one pod: a second copy is asked")
		case in.ScaleBudget != nil && to-from > *in.ScaleBudget:
			return asks("quiet mode adds at most %d pods a session across all Deployments, and %d are left", QuietPodBudget, *in.ScaleBudget)
		case to > base*ScaleUpMaxFactor || to-base > ScaleUpMaxStep:
			return asks("replicas %d → %d: it had %d when this session first saw it, and quiet mode allows at most ×%d and +%d in all", from, to, base, ScaleUpMaxFactor, ScaleUpMaxStep)
		case d == nil:
			return asks("the Deployment could not be read")
		case kobj.Get(d, "spec", "paused") == true:
			return asks("the Deployment is paused: new pods would go to its old ReplicaSets")
		case QuietTemplate(d) != "":
			return asks("%s", QuietTemplate(d))
		case RolloutSettled(d, in.ReplicaSets, in.ReplicaSetsRead) != "":
			return asks("%s", RolloutSettled(d, in.ReplicaSets, in.ReplicaSetsRead))
		case surgeOf(d, from) < 1:
			return asks("the Deployment's maxSurge resolves to 0: its rollouts stop a pod before a new one is ready")
		}
		v = QuietVerdict{Shape: ShapeScaleUp, What: fmt.Sprintf("replicas %d → %d", from, to)}
	case all(paths, imagePath):
		if r.Subresource != "" || gr != "apps/deployments" {
			return asks("a quiet image change is for Deployments only")
		}
		if len(paths) > 1 {
			return asks("the images of %d containers change in one write; quiet mode takes one", len(paths))
		}
		if v := nonLocalVolume(before); v != "" {
			// A new version may migrate the data on its volume, and that
			// cannot be undone by setting the old tag back.
			return asks("the Deployment's pods mount a %s volume: a new version may run irreversible data migrations", v)
		}
		if why := QuietTemplate(before); why != "" {
			return asks("%s", why)
		}
		if why := RolloutSettled(before, in.ReplicaSets, in.ReplicaSetsRead); why != "" {
			return asks("%s", why)
		}
		if kobj.Get(before, "spec", "paused") == true {
			// Stored now, rolled out when someone resumes it (review round 5).
			return asks("the Deployment is paused: the change would roll out later, when someone resumes it")
		}
		replicas := int64(1)
		if n, ok := kobj.Int(before, "spec", "replicas"); ok {
			replicas = n
		}
		if surge, unavail, ok := Fenceposts(before); !ok {
			return asks("kube-belay cannot read the Deployment's rollout strategy")
		} else if replicas > 0 && unavail >= replicas {
			return asks("the Deployment's rollout may stop all its %d pod(s) at once (maxUnavailable resolves to %d)", replicas, unavail)
		} else if replicas == 1 && surge < 1 {
			return asks("the Deployment runs one pod and maxSurge resolves to 0: the rollout stops it before the new one is ready")
		}
		var parts []string
		for _, p := range paths {
			ov, _ := qget(before, p)
			nv, _ := qget(after, p)
			o, _ := ov.(string)
			n, _ := nv.(string)
			if why := sameRepoPinned(o, n); why != "" {
				return asks("image %s → %s: %s", o, n, why)
			}
			parts = append(parts, o+" → "+n)
		}
		allowed["KB116"] = true
		v = QuietVerdict{Shape: ShapeImageTag, What: "image tag " + strings.Join(parts, ", ")}
	default:
		return asks("it changes %s, which is not one quiet change", describePaths(paths))
	}
	for _, f := range findings {
		if !allowed[f.ID] {
			return asks("%s fired", f.ID)
		}
	}
	return v
}

// safeQuery are the query parameters a quiet write may carry.
var safeQuery = map[string]bool{"fieldManager": true, "fieldValidation": true, "pretty": true}

// unsafeQuery is the first query parameter not in safeQuery ("" for none).
func unsafeQuery(raw string) string {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return "(unreadable)"
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !safeQuery[k] {
			return k
		}
	}
	return ""
}

func named(list []string, ns string) bool {
	for _, n := range list {
		if n == ns {
			return true
		}
	}
	return false
}

// QuietPodBudget is how many pods quiet scale ups may add in one serve
// session, across all Deployments.
const QuietPodBudget = 20

// localVolumes are the volume kinds whose data lives and dies with the pod
// and that kube-belay knows hold no data of their own to migrate or to
// share: everything else (a claim, an ephemeral claim, nfs, iscsi, csi,
// hostPath, cephfs …) may be shared data (review round 5: postgres on an
// inline nfs volume was scaled and upgraded quietly).
var localVolumes = map[string]bool{"emptyDir": true, "configMap": true, "secret": true, "downwardAPI": true, "projected": true}

// nonLocalVolume is the kind of the first volume of a Deployment's pod
// template that is not pod-local ("" when all are): a projected volume
// counts only when all its sources are configMap, secret or downwardAPI.
func nonLocalVolume(d map[string]any) string {
	for _, vol := range kobj.Slice(d, "spec", "template", "spec", "volumes") {
		m, _ := vol.(map[string]any)
		if len(m) < 2 {
			return "source-less" // no source kube-belay can name
		}
		for k := range m {
			if k == "name" {
				continue
			}
			if !localVolumes[k] {
				return k
			}
			if k == "projected" {
				for _, src := range kobj.Slice(m, "projected", "sources") {
					sm, _ := src.(map[string]any)
					for sk := range sm {
						if sk != "configMap" && sk != "secret" && sk != "downwardAPI" {
							return "projected " + sk
						}
					}
				}
			}
		}
	}
	return ""
}

// surgeOf is a Deployment's resolved maxSurge for replicas pods.
func surgeOf(d map[string]any, replicas int64) int64 {
	surge, _, ok := fenceposts(d, replicas)
	if !ok {
		return 0
	}
	return surge
}

// annotatedKinds may change annotations quietly: kinds whose own
// controllers act on no annotation outside the service prefixes. Services
// (load balancer controllers, external-dns), Ingresses, Pods (meshes,
// backup hooks), DaemonSets (the API server reads the unprefixed
// deprecated.daemonset.template.generation), ConfigMaps (kiwigrid's
// k8s-sidecar reads k8s-sidecar-target-directory), Namespaces, Secrets,
// ServiceAccounts (cloud identities) and custom resources (their
// operators) are asked.
var annotatedKinds = map[string]bool{"apps/deployments": true, "apps/statefulsets": true}

// statusKinds have a status subresource, so a write to the object cannot
// change their status.
var statusKinds = map[string]bool{"apps/deployments": true, "apps/statefulsets": true}

// imagePath is the image of a container (not an init container: review
// round 6, an init container ran migrations against a database over the
// network).
func imagePath(p qpath) bool {
	return len(p) == 6 && p[0] == "spec" && p[1] == "template" && p[2] == "spec" &&
		p[3] == "containers" && isIndex(p[4]) && p[5] == "image"
}

func isIndex(s string) bool {
	i, err := strconv.Atoi(s)
	return err == nil && i >= 0 && strconv.Itoa(i) == s
}

// ---- the copy that is compared ----------------------------------------------

// quietCopy is the object without the fields the API server changes on
// every write and that carry no instruction for anyone:
//
//   - metadata.resourceVersion: a new one on every write;
//   - metadata.generation: the server counts spec changes in it;
//   - metadata.managedFields: compared on its own (ownersChange);
//   - status, only where the write cannot change it (Deployments and
//     StatefulSets have a status subresource, and a /scale
//     answer carries the workload's status): a controller may write it
//     between kube-belay's read and its dry run.
//
// Everything else counts: labels, ownerReferences, finalizers, the uid,
// empty against absent.
func quietCopy(obj map[string]any, gr, sub string) map[string]any {
	b, _ := json.Marshal(obj)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	if md := kobj.Map(c, "metadata"); md != nil {
		delete(md, "resourceVersion")
		delete(md, "generation")
		delete(md, "managedFields")
	}
	if sub == "scale" || statusKinds[gr] {
		delete(c, "status")
	}
	return c
}

// qpath is a path in an object: map keys and list indexes.
type qpath []string

func (p qpath) is(parts ...string) bool { return reflect.DeepEqual([]string(p), parts) }

func (p qpath) String() string { return strings.Join(p, ".") }

// key is the path as a map key: its parts cannot run together, as they can
// in String when a key holds a dot.
func (p qpath) key() string { return strings.Join(p, "\x00") }

func all(ps []qpath, f func(qpath) bool) bool {
	for _, p := range ps {
		if !f(p) {
			return false
		}
	}
	return len(ps) > 0
}

func describePaths(ps []qpath) string {
	var s []string
	for i, p := range ps {
		if i == 4 {
			s = append(s, fmt.Sprintf("and %d more", len(ps)-4))
			break
		}
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

// qdiff lists every path where b and a differ, exactly: maps key by key
// (a key one side lacks is named; when the other side holds a non-empty
// map there, each key of that map is named instead), lists of the same
// length index by index, a list whose length changes as a whole. A missing
// value and an empty one differ.
func qdiff(b, a any, path qpath, out *[]qpath) {
	at := func(k string) qpath { return append(append(qpath{}, path...), k) }
	bm, bIsMap := b.(map[string]any)
	am, aIsMap := a.(map[string]any)
	if bIsMap && aIsMap {
		keys := map[string]bool{}
		for k := range bm {
			keys[k] = true
		}
		for k := range am {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			bv, bok := bm[k]
			av, aok := am[k]
			switch {
			case bok && aok:
				qdiff(bv, av, at(k), out)
			case aok && nonEmptyMap(av):
				qdiff(map[string]any{}, av, at(k), out)
			case bok && nonEmptyMap(bv):
				qdiff(bv, map[string]any{}, at(k), out)
			default:
				*out = append(*out, at(k))
			}
		}
		return
	}
	bl, bIsList := b.([]any)
	al, aIsList := a.([]any)
	if bIsList && aIsList && len(bl) == len(al) {
		for i := range bl {
			qdiff(bl[i], al[i], at(strconv.Itoa(i)), out)
		}
		return
	}
	if !reflect.DeepEqual(b, a) {
		*out = append(*out, append(qpath{}, path...))
	}
}

func nonEmptyMap(v any) bool { m, ok := v.(map[string]any); return ok && len(m) > 0 }

// qget is the value at a path (map keys and list indexes), and whether it
// is there.
func qget(v any, p qpath) (any, bool) {
	for _, k := range p {
		switch c := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = c[k]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(c) {
				return nil, false
			}
			v = c[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// ---- field owners ---------------------------------------------------------

// ownersChange says why a change of metadata.managedFields is not quiet:
// a server-side apply owner (operation Apply) that is new, gone, or whose
// set of fields changes in any way. Such an owner removes the fields it
// owns when a later apply of its leaves them out; a write that hands it
// fields can make that apply delete them, and a write that takes fields
// from it (two quiet patches, a value changed and changed back, moved a
// field from the person's apply owner to kubectl-patch: round 1 of the
// review) makes the person's later apply that drops the field keep it.
// Owners of kind Update only record who wrote a field last and may change.
func ownersChange(before, after map[string]any) string {
	key := func(e any) string {
		return kobj.Str(e, "manager") + "\x00" + kobj.Str(e, "subresource") + "\x00" + kobj.Str(e, "apiVersion")
	}
	collect := func(o map[string]any) (map[string]map[string]bool, string) {
		out := map[string]map[string]bool{}
		for _, e := range kobj.Slice(o, "metadata", "managedFields") {
			if kobj.Str(e, "operation") != "Apply" {
				continue
			}
			if t := kobj.Str(e, "fieldsType"); t != "" && t != "FieldsV1" {
				return nil, "a field owner has fields kube-belay cannot read (" + t + ")"
			}
			out[key(e)] = fieldSet(kobj.Get(e, "fieldsV1"))
		}
		return out, ""
	}
	old, why := collect(before)
	if why != "" {
		return why
	}
	cur, why := collect(after)
	if why != "" {
		return why
	}
	name := func(k string) string { return strings.SplitN(k, "\x00", 2)[0] }
	for k, fs := range cur {
		was, ok := old[k]
		if !ok {
			return fmt.Sprintf("server-side apply makes %s an owner of fields; a later apply of its can remove them", name(k))
		}
		for f := range fs {
			if !was[f] {
				return fmt.Sprintf("server-side apply gives %s more fields to own (%s); a later apply of its can remove them", name(k), strings.TrimPrefix(f, "."))
			}
		}
		for f := range was {
			if !fs[f] {
				return fmt.Sprintf("the server-side apply owner %s loses the field %s; a later apply of its that leaves it out would no longer remove it", name(k), strings.TrimPrefix(f, "."))
			}
		}
	}
	for k := range old {
		if _, ok := cur[k]; !ok {
			return fmt.Sprintf("the server-side apply owner %s loses every field it owned", name(k))
		}
	}
	return ""
}

// fieldSet is every node of a fieldsV1 tree, as a path.
func fieldSet(v any) map[string]bool {
	out := map[string]bool{}
	var walk func(any, string)
	walk = func(v any, p string) {
		m, _ := v.(map[string]any)
		for k, c := range m {
			q := p + "." + k
			out[q] = true
			walk(c, q)
		}
	}
	walk(v, "")
	return out
}

// ---- kubectl apply's record ------------------------------------------------

// lastAppliedFollows says why a change of the last-applied annotation is
// not quiet ("" when it changes exactly the fields the write changes, to
// the same values). kubectl apply compares the next manifest with this
// record and deletes what the record has and the manifest lacks, so a
// record the write rewrote freely could make the next apply delete fields.
func lastAppliedFollows(before, after map[string]any, changed []qpath) string {
	var ob, oa map[string]any
	sb := kobj.Str(before, "metadata", "annotations", LastApplied)
	sa := kobj.Str(after, "metadata", "annotations", LastApplied)
	if sb == "" || sa == "" || json.Unmarshal([]byte(sb), &ob) != nil || json.Unmarshal([]byte(sa), &oa) != nil || ob == nil || oa == nil {
		return "kubectl's last-applied record is written or removed, not only updated"
	}
	var paths []qpath
	qdiff(ob, oa, nil, &paths)
	want := map[string]bool{}
	for _, p := range changed {
		want[p.key()] = true
	}
	for _, p := range paths {
		lv, lok := qget(oa, p)
		ov, ook := qget(after, p)
		if !want[p.key()] || lok != ook || !reflect.DeepEqual(lv, ov) {
			return "kubectl's last-applied record changes in " + p.String() + ", which is not what the write changes"
		}
	}
	return ""
}

// ---- annotations ------------------------------------------------------------

// serviceDomains are annotation prefixes (the part before the slash, and
// every subdomain of it) that Kubernetes, Helm and common controllers act
// on. The list cannot be complete; see servicePrefixWords too.
var serviceDomains = []string{
	// Kubernetes itself and kubectl (deployment.kubernetes.io, kubectl.kubernetes.io,
	// service.beta.kubernetes.io for cloud load balancers, *.ingress.kubernetes.io,
	// external-dns.alpha.kubernetes.io, cluster-autoscaler.kubernetes.io …).
	"kubernetes.io", "k8s.io", "x-k8s.io", "k8s.aws",
	// Helm: release ownership (meta.helm.sh) and helm.sh/resource-policy (keep on uninstall), hooks.
	"helm.sh",
	// GitOps and deployment tools: they sync, prune, ignore or restart by annotation.
	"argoproj.io", "fluxcd.io", "weave.works", "k14s.io", "carvel.dev", "cattle.io", "rancher.io", "rancher.com",
	"spinnaker.io", "tekton.dev", "pulumi.com", "keel.sh", "stakater.com", "pusher.com", "kustomize.io", "werf.io", "kluctl.io",
	// Meshes, ingress and gateways, load balancers, DNS.
	"istio.io", "linkerd.io", "traefik.io", "containo.us", "konghq.com", "haproxy.org", "haproxy.com", "nginx.org", "nginx.com",
	"getambassador.io", "projectcontour.io", "heptio.com", "universe.tf", "cilium.io", "projectcalico.org", "tigera.io", "cncf.io",
	"envoyproxy.io", "solo.io", "consul.hashicorp.com",
	// Cloud providers and their identities.
	"amazonaws.com", "amazon.com", "aws", "gke.io", "google.com", "googleapis.com", "azure.com", "microsoft.com", "azure.workload.identity",
	"digitalocean.com", "oracle.com", "ibm.com", "alibabacloud.com", "aliyun.com", "linode.com", "hetzner.cloud", "openstack.org",
	// Secrets, certificates, policy, backup, scaling, observability that injects or acts.
	"hashicorp.com", "external-secrets.io", "cert-manager.io", "kyverno.io", "gatekeeper.sh", "openpolicyagent.org", "velero.io",
	"karpenter.sh", "keda.sh", "kubevirt.io", "kruise.io", "crossplane.io", "knative.dev", "dapr.io", "openshift.io", "redhat.com",
	"datadoghq.com", "prometheus.io", "opentelemetry.io", "jaegertracing.io", "dynatrace.com", "newrelic.com", "elastic.co", "grafana.com",
	"fluentbit.io", "sumologic.com", "splunk.com", "instana.io",
}

// servicePrefixWords: a prefix that contains one of these is treated as a
// tool's, whatever its domain ("when unsure, it asks").
var servicePrefixWords = []string{
	"kube", "k8s", "helm", "argo", "flux", "istio", "linkerd", "mesh", "sidecar", "inject", "reload", "restart",
	"ingress", "gateway", "loadbalancer", "load-balancer", "dns", "cloud", "aws", "eks", "gke", "gcp", "google", "azure", "aks",
	"vault", "secret", "cert", "backup", "velero", "autoscal", "scale", "rollout", "deploy", "policy", "admission", "webhook",
	"operator", "controller", "monitor", "prometheus", "datadog", "otel", "telemetry", "trac", "network", "security", "rbac",
	"auth", "iam", "identity", "gitops", "sync", "prune", "keel", "wave", "kapp", "kustomize", "cattle", "rancher", "openshift",
}

var annotationKey = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)

// inertAnnotations are keys under a service prefix that nothing acts on:
// kubernetes.io/change-cause is copied by the Deployment controller to the
// new ReplicaSet and shown by `kubectl rollout history`, nothing more.
var inertAnnotations = map[string]bool{"kubernetes.io/change-cause": true}

// actedOnKeys are unprefixed keys that something acts on:
// deprecated.daemonset.template.generation is read by the API server and
// the DaemonSet controller (DaemonSets are asked anyway).
var actedOnKeys = map[string]bool{"deprecated.daemonset.template.generation": true, "k8s-sidecar-target-directory": true}

// QuietAnnotation says why an annotation key is not quiet ("" when it
// is). The list is closed (review round 2: janitor/ttl, which kube-janitor
// acts on by deleting the object, litmuschaos.io/chaos and
// polaris.fairwinds.com/exempt passed a list of prefixes to refuse):
// kubernetes.io/change-cause, and keys whose prefix (before the /) is
// exactly one of the domains the person named with
// --quiet-annotation-domain. Unprefixed keys ask.
func QuietAnnotation(key string, domains []string) string {
	if inertAnnotations[key] {
		return ""
	}
	if !annotationKey.MatchString(key) {
		return "is not a plain annotation key"
	}
	prefix, _, found := strings.Cut(key, "/")
	if !found {
		return "has no domain prefix; quiet mode lets through only keys under a domain you named with --quiet-annotation-domain"
	}
	for _, d := range domains {
		if prefix == d {
			return ""
		}
	}
	return "has the prefix " + prefix + ", which is not a domain you named with --quiet-annotation-domain"
}

// ServiceDomain says why a domain may not be named with
// --quiet-annotation-domain ("" when it may): it is, or is under, a domain
// Kubernetes, Helm or a common tool acts on, or contains such a tool's
// word, or is not a plain lower-case domain.
func ServiceDomain(domain string) string {
	if strings.ContainsAny(domain, "*?[]/") || domain == "" || !annotationKey.MatchString(domain+"/x") || strings.ToLower(domain) != domain {
		return "not a plain domain (no wildcards, no slash, lower case)"
	}
	return ServiceAnnotation(domain + "/x")
}

// ServiceAnnotation says why an annotation key looks like one a service
// acts on ("" when kube-belay knows none that does). Quiet mode uses it
// only to refuse a domain the person names; the annotation shape itself
// takes a closed list (QuietAnnotation).
func ServiceAnnotation(key string) string {
	if inertAnnotations[key] {
		return ""
	}
	if !annotationKey.MatchString(key) {
		return "is not a plain annotation key"
	}
	if actedOnKeys[key] {
		return "is read by the cluster or a common tool"
	}
	prefix, _, found := strings.Cut(key, "/")
	if !found {
		return ""
	}
	prefix = strings.ToLower(prefix)
	for _, d := range serviceDomains {
		if prefix == d || strings.HasSuffix(prefix, "."+d) {
			return "has the prefix " + prefix + ", which a controller may act on"
		}
	}
	for _, w := range servicePrefixWords {
		if strings.Contains(prefix, w) {
			return "has the prefix " + prefix + ", which looks like a tool's (it contains " + w + ")"
		}
	}
	return ""
}

// ---- images ---------------------------------------------------------------

var pinnedTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// versionTag is a tag with at least two numeric components: 1.25,
// v2.3.1, 1.25.4-alpine. node:20, alpine:3 and stable-2 name a line of
// releases that moves; they are asked.
var versionTag = regexp.MustCompile(`^v?[0-9]+\.[0-9]+(\.[0-9]+)*([-+_][A-Za-z0-9._-]+)?$`)

// splitImage splits [registry/]repository[:tag][@digest].
func splitImage(image string) (repo, tag, digest string) {
	if i := strings.Index(image, "@"); i >= 0 {
		image, digest = image[:i], image[i+1:]
	}
	slash := strings.LastIndex(image, "/")
	if c := strings.LastIndex(image, ":"); c > slash {
		image, tag = image[:c], image[c+1:]
	}
	return image, tag, digest
}

// sameRepoPinned says why old → new is not a quiet tag change ("" when
// it is): both must be the same repository, written the same way, each
// with a tag that is pinned (a version of at least two numbers, without
// latest), and no digest. A digest is pinned too, but with one the
// tag a person reads is not what runs, and a digest says nothing to a
// reader; it is asked.
func sameRepoPinned(old, cur string) string {
	ro, to, do := splitImage(old)
	rn, tn, dn := splitImage(cur)
	switch {
	case do != "" || dn != "":
		return "a digest is asked"
	case ro != rn:
		return "the registry or repository changes"
	case to == "" || tn == "":
		return "no tag (latest)"
	case !pinnedTag.MatchString(to) || !pinnedTag.MatchString(tn):
		return "not a plain tag"
	case strings.Contains(strings.ToLower(to), "latest") || strings.Contains(strings.ToLower(tn), "latest"):
		return "a tag that moves"
	case !versionTag.MatchString(to) || !versionTag.MatchString(tn):
		return "a tag without a version of at least two numbers (like 1.25)"
	case to == tn:
		return "the tag does not change"
	}
	return upgrade(to, tn)
}

var versionParts = regexp.MustCompile(`^(v?)([0-9]+(?:\.[0-9]+)+)(.*)$`)

// upgrade says why tag cur is not a higher version than old with the same
// form ("" when it is): the same v prefix, the same suffix after the
// numbers (1.25.4-alpine to 1.25.5-alpine, never to -debug or
// -windowsservercore), and the numbers strictly greater, compared one by
// one (a missing number counts as 0). Review round 2: a downgrade and
// other builds passed as "a tag change".
func upgrade(old, cur string) string {
	o, c := versionParts.FindStringSubmatch(old), versionParts.FindStringSubmatch(cur)
	if o == nil || c == nil {
		return "not a version kube-belay can compare"
	}
	if o[1] != c[1] || o[3] != c[3] {
		return "another form of tag (" + old + " → " + cur + "): another prefix or suffix is another build"
	}
	on, cn := strings.Split(o[2], "."), strings.Split(c[2], ".")
	for _, x := range append(append([]string{}, on...), cn...) {
		if len(x) > 9 {
			return "a version number kube-belay does not compare (more than 9 digits)"
		}
	}
	if on[0] != cn[0] {
		// A new major version may run irreversible data migrations.
		return "another major version (" + old + " → " + cur + ")"
	}
	if strings.TrimLeft(on[0], "0") == "" && (len(on) < 2 || len(cn) < 2 || on[1] != cn[1]) {
		// Under major 0 semantic versioning promises nothing: the minor
		// version must stay too (review round 4: 0.1 → 0.99 passed).
		return "another minor version under major version 0 (" + old + " → " + cur + ")"
	}
	for i := 0; i < len(on) || i < len(cn); i++ {
		a, b := 0, 0
		if i < len(on) {
			a, _ = strconv.Atoi(on[i])
		}
		if i < len(cn) {
			b, _ = strconv.Atoi(cn[i])
		}
		switch {
		case b > a:
			return ""
		case b < a:
			return "a lower version (" + old + " → " + cur + ")"
		}
	}
	return "the same version written another way"
}

// ---- namespaces and ConfigMaps ----------------------------------------------

// systemNamespaceWords: a namespace whose name contains one of these
// belongs to the cluster or its tooling, for quiet mode.
var systemNamespaceWords = []string{
	"kube", "system", "openshift", "cattle", "istio", "linkerd", "argo", "flux", "cert-manager", "ingress", "gateway",
	"monitoring", "prometheus", "grafana", "vault", "external-secrets", "velero", "karpenter", "keda", "calico", "tigera",
	"cilium", "kyverno", "gatekeeper", "operator", "crossplane", "knative", "tekton", "local-path", "metallb",
}

// SystemNamespace reports whether quiet mode treats ns as the cluster's
// or its tooling's: every write there is asked.
func SystemNamespace(ns string) bool {
	l := strings.ToLower(ns)
	for _, w := range systemNamespaceWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
