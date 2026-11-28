// Derived from github.com/andronaft/k8s-guardian internal/diff/diff.go at
// commit bb0a0d3 (Apache-2.0, same author): walk, namedList, byName, join,
// render, redact, servicePorts and the rollout checks. Rewritten from
// yaml.Node to map[string]any, and changed to compare two full objects
// (the live one and the API server's dry-run answer) in both directions.

package consequence

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Change is one changed leaf between the live object and the dry-run answer.
type Change struct {
	Path string `json:"path"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

func (c Change) String() string { return fmt.Sprintf("%s: %s → %s", c.Path, c.Old, c.New) }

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
	return Change{path, o, c}
}

// sameScalar compares the whole values, never their display: two strings
// that agree in their first 80 characters, or differ only in a control
// character, are different (H6 of the round-1 review).
func sameScalar(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	if !aok || !bok {
		return false
	}
	x, err1 := resource.ParseQuantity(as)
	y, err2 := resource.ParseQuantity(bs)
	return err1 == nil && err2 == nil && x.Cmp(y) == 0
}

func namedList(l []any) bool {
	if len(l) == 0 {
		return false
	}
	for _, it := range l {
		if kobj.Str(it, "name") == "" {
			return false
		}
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

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case map[string]any:
		return len(x) == 0
	case []any:
		return len(x) == 0
	}
	return false
}

// walk compares cur (after) with old (before). Unlike guardian's walk,
// which compares a local manifest with a live object and so ignores fields
// missing locally, both sides here are full objects: keys that disappear
// are reported as removed.
func walk(cur, old any, path string, out *[]Change) {
	if empty(cur) && empty(old) {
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
				walk(it, byName(o, name), fmt.Sprintf("%s[%s]", path, name), out)
			}
			for _, it := range o {
				if name := kobj.Str(it, "name"); !seen[name] {
					*out = append(*out, Change{fmt.Sprintf("%s[%s]", path, name), "present", "<removed>"})
				}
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
		*out = append(*out, Change{path, render(old), "<removed>"})
	default:
		if !sameScalar(cur, old) {
			*out = append(*out, change(path, old, cur))
		}
	}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	if strings.ContainsAny(key, "./") {
		return path + "['" + key + "']"
	}
	return path + "." + key
}

// redact hides Secret values: only the fact that a key changed is shown.
func redact(changes []Change) {
	for i, c := range changes {
		if strings.HasPrefix(c.Path, "data") || strings.HasPrefix(c.Path, "stringData") {
			changes[i].Old, changes[i].New = redacted(c.Old), redacted(c.New)
		}
	}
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
