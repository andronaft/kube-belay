// Derived from github.com/andronaft/k8s-guardian internal/diff/diff.go at
// commit bb0a0d3 (Apache-2.0, same author): walk, namedList, byName, join,
// render, redact, servicePorts and the rollout checks. Rewritten from
// yaml.Node to map[string]any, and changed to compare two full objects
// (the live one and the API server's dry-run answer) in both directions.

package consequence

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Change is one changed leaf between the live object and the dry-run answer.
// Path, Old and New are for display (visible, cut); OldFull and NewFull are
// the whole values, for the digest of what the person was shown (R2-M6 of
// the round-2 review). They are never printed or logged.
type Change struct {
	Path    string `json:"path"`
	Old     string `json:"old"`
	New     string `json:"new"`
	OldFull string `json:"-"`
	NewFull string `json:"-"`
}

func (c Change) String() string {
	return fmt.Sprintf("%s: %s → %s", textsafe.Visible(c.Path), textsafe.Visible(c.Old), textsafe.Visible(c.New))
}

// noise is removed before comparing: fields every write changes.
var noiseMeta = []string{"managedFields", "resourceVersion", "generation", "uid", "creationTimestamp", "selfLink"}
var noiseAnnotations = []string{"kubectl.kubernetes.io/last-applied-configuration", "deployment.kubernetes.io/revision"}

// Clean returns a copy without status and the noisy metadata fields.
func Clean(obj map[string]any) map[string]any {
	if obj == nil {
		return nil
	}
	b, _ := json.Marshal(obj)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	delete(c, "status")
	if md := kobj.Map(c, "metadata"); md != nil {
		for _, k := range noiseMeta {
			delete(md, k)
		}
		if an := kobj.Map(md, "annotations"); an != nil {
			for _, k := range noiseAnnotations {
				delete(an, k)
			}
			if len(an) == 0 {
				delete(md, "annotations")
			}
		}
	}
	return c
}

// Diff lists leaf changes from before to after (both cleaned first).
// Secret data values are redacted.
func Diff(before, after map[string]any) []Change {
	var out []Change
	walk(Clean(after), Clean(before), "", &out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if kobj.Kind(after) == "Secret" || kobj.Kind(before) == "Secret" {
		redact(out)
	}
	return out
}

// Exact returns a copy of a stored object without the fields that change on
// every write and say nothing about its content: metadata.resourceVersion
// and the time of each managedFields entry. Two objects whose Exact copies
// are deeply equal are the same stored object (R2-C2 of the round-2
// review); everything else counts: status, generation, annotations,
// field owners, list order, empty against absent.
func Exact(obj map[string]any) map[string]any {
	if obj == nil {
		return nil
	}
	b, _ := json.Marshal(obj)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	if md := kobj.Map(c, "metadata"); md != nil {
		delete(md, "resourceVersion")
		for _, e := range kobj.Slice(md, "managedFields") {
			if m, ok := e.(map[string]any); ok {
				delete(m, "time")
			}
		}
	}
	return c
}

// SameStored reports whether two objects are the same stored object (see
// Exact).
func SameStored(before, after map[string]any) bool {
	if before == nil || after == nil {
		return false
	}
	return reflect.DeepEqual(Exact(before), Exact(after))
}

// HiddenChanges lists what differs in the fields Diff leaves out (status,
// generation, kubectl's last-applied annotation, field owners), for a
// write whose Diff is empty but which is not the same stored object: the
// person then sees why it is asked instead of "nothing changes".
func HiddenChanges(before, after map[string]any) []Change {
	var out []Change
	b, a := Exact(before), Exact(after)
	for _, o := range []map[string]any{a, b} {
		if md := kobj.Map(o, "metadata"); md != nil {
			delete(md, "managedFields")
		}
	}
	walk(a, b, "", &out)
	if ob, oa := owners(before), owners(after); ob != oa {
		out = append(out, change("metadata.managedFields (field owners)", ob, oa))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if kobj.Kind(after) == "Secret" || kobj.Kind(before) == "Secret" {
		redact(out)
		for i, c := range out {
			if strings.Contains(c.Path, "last-applied-configuration") {
				out[i].Old, out[i].New = redacted(c.Old), redacted(c.New)
			}
		}
	}
	return out
}

// owners is the managers of managedFields with their operation and
// subresource, in order.
func owners(obj map[string]any) string {
	var parts []string
	for _, e := range kobj.Slice(obj, "metadata", "managedFields") {
		p := kobj.Str(e, "manager") + " " + kobj.Str(e, "operation")
		if sub := kobj.Str(e, "subresource"); sub != "" {
			p += " (" + sub + ")"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}

// MaxValue is how many characters of a value the prompt shows before it
// is cut; the comparison always uses the whole value.
const MaxValue = 80

func raw(v any) string {
	switch x := v.(type) {
	case nil:
		return "<none>"
	case string:
		return x
	case float64, bool:
		return kobj.Str(map[string]any{"v": x}, "v")
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func render(v any) string { return cutValue(raw(v), 0) }

// cutValue shows a value from rune `from` on, at most MaxValue runes, with
// its control characters made visible and what was left out counted.
func cutValue(s string, from int) string {
	r := []rune(s)
	if from > len(r) {
		from = len(r)
	}
	pre := ""
	if from > 0 {
		pre = fmt.Sprintf("…(from char %d) ", from+1)
	}
	rest := r[from:]
	if len(rest) <= MaxValue {
		return pre + textsafe.Visible(string(rest))
	}
	return pre + textsafe.Visible(string(rest[:MaxValue])) + fmt.Sprintf("… (+%d chars)", len(rest)-MaxValue)
}

// pair renders two different values so the difference is visible: when
// both are long and share a long prefix, both are shown from a little
// before the first character that differs.
func pair(old, cur any) (string, string) {
	o, c := raw(old), raw(cur)
	ro, rc := []rune(o), []rune(c)
	if old == nil || cur == nil || len(ro) <= MaxValue && len(rc) <= MaxValue {
		return render(old), render(cur)
	}
	i := 0
	for i < len(ro) && i < len(rc) && ro[i] == rc[i] {
		i++
	}
	from := 0
	if i > MaxValue-20 {
		from = i - 20
	}
	return cutValue(o, from), cutValue(c, from)
}

func change(path string, old, cur any) Change {
	o, c := pair(old, cur)
	return Change{Path: path, Old: o, New: c, OldFull: full(old), NewFull: full(cur)}
}

// full is the whole value for the digest; "" for absent, which differs
// from every present value (an empty string is `""`).
func full(v any) string {
	if v == nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// sameScalar compares the whole values, never their display: two strings
// that agree in their first 80 characters, or differ only in a control
// character, are different (H6 of the round-1 review). Strings that are
// equal as quantities are different too ("0077" and "77", "1.10" and
// "1.1"): both sides come from the API server, which already stores
// quantity fields in canonical form, and a ConfigMap value is not a
// quantity (R2-C2 of the round-2 review).
func sameScalar(a, b any) bool { return reflect.DeepEqual(a, b) }

// namedList reports whether l is a list of objects with distinct names,
// compared by name. A list with a repeated name is compared by position.
func namedList(l []any) bool {
	if len(l) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, it := range l {
		n := kobj.Str(it, "name")
		if n == "" || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

func byName(l []any, name string) any {
	for _, it := range l {
		if kobj.Str(it, "name") == name {
			return it
		}
	}
	return nil
}

// walk compares cur (after) with old (before). Unlike guardian's walk,
// which compares a local manifest with a live object and so ignores fields
// missing locally, both sides here are full objects: keys that disappear
// are reported as removed.
//
// An empty map or list and an absent field are different (R2-C2):
// `namespaceSelector: {}` in a NetworkPolicy peer admits every namespace,
// an absent one only the policy's own.
func walk(cur, old any, path string, out *[]Change) {
	if cur == nil && old == nil {
		return
	}
	switch c := cur.(type) {
	case map[string]any:
		o, ok := old.(map[string]any)
		if !ok {
			*out = append(*out, change(path, old, cur))
			return
		}
		keys := map[string]bool{}
		for k := range c {
			keys[k] = true
		}
		for k := range o {
			keys[k] = true
		}
		for k := range keys {
			walk(c[k], o[k], join(path, k), out)
		}
	case []any:
		o, ok := old.([]any)
		if !ok {
			*out = append(*out, change(path, old, cur))
			return
		}
		if namedList(c) && namedList(o) {
			seen := map[string]bool{}
			for _, it := range c {
				name := kobj.Str(it, "name")
				seen[name] = true
				walk(it, byName(o, name), fmt.Sprintf("%s[%s]", path, textsafe.Visible(name)), out)
			}
			for _, it := range o {
				if name := kobj.Str(it, "name"); !seen[name] {
					*out = append(*out, Change{Path: fmt.Sprintf("%s[%s]", path, textsafe.Visible(name)), Old: "present", New: "<removed>", OldFull: full(it)})
				}
			}
			// Order matters in many named lists: init containers run in
			// order, and env entries may refer to earlier ones ($(A)).
			if o, n := commonOrder(o, seen), commonOrder(c, names(o)); strings.Join(o, "\x00") != strings.Join(n, "\x00") {
				*out = append(*out, change(path+" (order)", strings.Join(o, ", "), strings.Join(n, ", ")))
			}
			return
		}
		if len(c) != len(o) {
			*out = append(*out, change(path, old, cur))
			return
		}
		for i := range c {
			walk(c[i], o[i], fmt.Sprintf("%s[%d]", path, i), out)
		}
	case nil:
		*out = append(*out, Change{Path: path, Old: render(old), New: "<removed>", OldFull: full(old)})
	default:
		if !sameScalar(cur, old) {
			*out = append(*out, change(path, old, cur))
		}
	}
}

// names is the set of names in a named list.
func names(l []any) map[string]bool {
	m := map[string]bool{}
	for _, it := range l {
		m[kobj.Str(it, "name")] = true
	}
	return m
}

// commonOrder is the names of l that are in keep, in l's order.
func commonOrder(l []any, keep map[string]bool) []string {
	var out []string
	for _, it := range l {
		if n := kobj.Str(it, "name"); keep[n] {
			out = append(out, n)
		}
	}
	return out
}

// join adds a map key to a path. The key is made visible first: keys of
// free-form fields (a CRD with x-kubernetes-preserve-unknown-fields,
// ConfigMap data) are the agent's, and a newline in one wrote fake lines
// into the approval box (R2-H4 of the round-2 review).
func join(path, key string) string {
	key = textsafe.Visible(key)
	if path == "" {
		return key
	}
	if strings.ContainsAny(key, "./") {
		return path + "['" + key + "']"
	}
	return path + "." + key
}

// redact hides Secret values: the box shows that a key changed and the
// lengths, never the values, so an erased value reads "(redacted, 12 bytes)
// → (empty)" and not "(redacted) → (redacted)" (R3-H1 of the round-3
// review).
func redact(changes []Change) {
	for i, c := range changes {
		if strings.HasPrefix(c.Path, "data") || strings.HasPrefix(c.Path, "stringData") {
			changes[i].Old, changes[i].New = redactedLen(c.Old, c.OldFull, c.Path), redactedLen(c.New, c.NewFull, c.Path)
		}
	}
}

// redactedLen is a Secret value shown as its length ("(empty)" for none).
func redactedLen(shown, full, path string) string {
	if shown == "<none>" || shown == "<removed>" || shown == "present" {
		return shown
	}
	var v string
	if json.Unmarshal([]byte(full), &v) != nil {
		return "(redacted)"
	}
	n := len(v)
	if strings.HasPrefix(path, "data") {
		if b, err := base64.StdEncoding.DecodeString(v); err == nil {
			n = len(b)
		}
	}
	if n == 0 {
		return "(empty)"
	}
	return fmt.Sprintf("(redacted, %d bytes)", n)
}

func redacted(v string) string {
	if v == "<none>" || v == "<removed>" || v == "present" {
		return v
	}
	return "(redacted)"
}

// changed reports whether the value at path differs.
func changed(before, after map[string]any, path ...string) bool {
	var ch []Change
	walk(kobj.Get(after, path...), kobj.Get(before, path...), "", &ch)
	return len(ch) > 0
}

// servicePortChanges is guardian's servicePorts: removed or renumbered ports.
func servicePortChanges(before, after map[string]any) []string {
	key := func(p any) string {
		if n := kobj.Str(p, "name"); n != "" {
			return n
		}
		return kobj.Str(p, "port")
	}
	cur := map[string]any{}
	for _, p := range kobj.Slice(after, "spec", "ports") {
		cur[key(p)] = p
	}
	var msgs []string
	for _, op := range kobj.Slice(before, "spec", "ports") {
		np, ok := cur[key(op)]
		switch {
		case !ok:
			msgs = append(msgs, fmt.Sprintf("port %s is removed", kobj.Str(op, "port")))
		case kobj.Str(np, "port") != kobj.Str(op, "port"):
			msgs = append(msgs, fmt.Sprintf("port %s → %s", kobj.Str(op, "port"), kobj.Str(np, "port")))
		case kobj.Str(np, "targetPort") != kobj.Str(op, "targetPort"):
			msgs = append(msgs, fmt.Sprintf("port %s now targets %s instead of %s", kobj.Str(op, "port"), kobj.Str(np, "targetPort"), kobj.Str(op, "targetPort")))
		}
	}
	sort.Strings(msgs)
	return msgs
}

// podSpecPath is where a kind keeps its pod spec.
func podSpecPath(kind string) []string {
	switch kind {
	case "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job":
		return []string{"spec", "template", "spec"}
	case "CronJob":
		return []string{"spec", "jobTemplate", "spec", "template", "spec"}
	case "Pod":
		return []string{"spec"}
	}
	return nil
}

// imageChanges is guardian's image comparison from rollout().
func imageChanges(before, after map[string]any) []string {
	path := podSpecPath(kobj.Kind(after))
	if path == nil {
		return nil
	}
	var out []string
	for _, list := range []string{"initContainers", "containers"} {
		old := kobj.Slice(before, append(path, list)...)
		for _, c := range kobj.Slice(after, append(path, list)...) {
			oc := byName(old, kobj.Str(c, "name"))
			if oc == nil {
				continue
			}
			if o, n := kobj.Str(oc, "image"), kobj.Str(c, "image"); o != n {
				out = append(out, fmt.Sprintf("%s: %s → %s", kobj.Str(c, "name"), safeText(o, 60), safeText(n, 60)))
			}
		}
	}
	return out
}

// safeText shows control, bidi and zero-width characters of text that
// comes from the agent or the cluster as visible escapes, and cuts it to n
// runes (see textsafe).
func safeText(s string, n int) string { return textsafe.Cut(s, n) }

// SafeText is safeText for other packages.
func SafeText(s string, n int) string { return safeText(s, n) }
