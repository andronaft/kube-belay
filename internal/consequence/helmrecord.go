package consequence

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// HelmRecordType is the Secret type of Helm 3 and 4 release records.
const HelmRecordType = "helm.sh/release.v1"

// maxHelmRelease bounds a decompressed release record (a gzip bomb in a
// 3 MiB body must not take the proxy's memory).
const maxHelmRelease = 32 << 20

// HelmRelease is what a release record tells Helm: the decoded
// data.release of a Secret sh.helm.release.v1.<name>.v<N>.
type HelmRelease struct {
	Name, Namespace, Status string
	Version                 int
	// Objects are the kind/namespace/name of every document of the
	// manifest: what Helm's next upgrade compares with the new chart (and
	// deletes when the chart lacks it), what rollback re-applies and what
	// uninstall deletes.
	Objects []string
	// Unreadable counts manifest documents kube-belay could not parse.
	Unreadable int
	// Hooks are "<events>: <Kind> <name>": what Helm runs around install,
	// upgrade, rollback, uninstall and test.
	Hooks []string
	// content is the record without info (status, times, notes) and
	// without each hook's last_run: what is the same in a status-only
	// rewrite.
	content map[string]any
}

// DecodeHelmRecord decodes a release record Secret (data.release: base64
// of base64 of gzipped JSON, or of plain JSON, as Helm's own decoder
// accepts).
func DecodeHelmRecord(secret map[string]any) (*HelmRelease, error) {
	v, ok := kobj.Map(secret, "data")["release"].(string)
	if !ok || v == "" {
		return nil, errors.New("it has no data.release")
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, errors.New("data.release is not base64")
	}
	if b, err = base64.StdEncoding.DecodeString(string(b)); err != nil {
		return nil, errors.New("data.release is not base64 inside")
	}
	if len(b) > 3 && bytes.Equal(b[:3], []byte{0x1f, 0x8b, 0x08}) {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, errors.New("data.release is not valid gzip")
		}
		b, err = io.ReadAll(io.LimitReader(zr, maxHelmRelease+1))
		if err != nil {
			return nil, errors.New("data.release is not valid gzip")
		}
		if len(b) > maxHelmRelease {
			return nil, fmt.Errorf("data.release is larger than %d bytes unpacked", maxHelmRelease)
		}
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, errors.New("data.release is not a JSON release")
	}
	rel := &HelmRelease{Name: kobj.Str(raw, "name"), Namespace: kobj.Str(raw, "namespace"), Status: kobj.Str(raw, "info", "status")}
	if n, ok := raw["version"].(float64); ok {
		rel.Version = int(n)
	}
	manifest, _ := raw["manifest"].(string)
	rel.Objects, rel.Unreadable = manifestObjects(manifest, rel.Namespace)
	for _, h := range kobj.Slice(raw, "hooks") {
		events := stringsOf(kobj.Slice(h, "events"))
		if len(events) == 0 {
			events = []string{"(no event)"}
		}
		rel.Hooks = append(rel.Hooks, strings.Join(events, ",")+": "+kobj.Str(h, "kind")+" "+kobj.Str(h, "name"))
	}
	sort.Strings(rel.Hooks)
	content := map[string]any{}
	for k, v := range raw {
		if k != "info" {
			content[k] = v
		}
	}
	if hooks, ok := content["hooks"].([]any); ok {
		var hs []any
		for _, h := range hooks {
			if m, ok := h.(map[string]any); ok {
				c := map[string]any{}
				for k, v := range m {
					if k != "last_run" {
						c[k] = v
					}
				}
				hs = append(hs, c)
			} else {
				hs = append(hs, h)
			}
		}
		content["hooks"] = hs
	}
	rel.content = content
	return rel, nil
}

// SameContent reports whether two records tell Helm the same thing apart
// from their status: Helm's own rewrites (pending → deployed, deployed →
// superseded, uninstalling) keep everything but info and the hooks'
// last_run.
func (r *HelmRelease) SameContent(o *HelmRelease) bool {
	return reflect.DeepEqual(r.content, o.content)
}

// helmSep is Helm's own manifest separator (releaseutil.SplitManifests).
var helmSep = regexp.MustCompile(`(?:^|\s*\n)---\s*`)

// manifestObjects lists kind, namespace and name of each document.
func manifestObjects(manifest, ns string) (objs []string, unreadable int) {
	for _, doc := range helmSep.Split(manifest, -1) {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			unreadable++
			continue
		}
		if len(o) == 0 {
			continue
		}
		kind, name := kobj.Kind(o), kobj.Name(o)
		if kind == "" || name == "" {
			unreadable++
			continue
		}
		where := kobj.Namespace(o)
		if where != "" && where != ns {
			name = where + "/" + name
		}
		objs = append(objs, kind+" "+name)
	}
	sort.Strings(objs)
	return objs, unreadable
}

// helmRecordName reads release and revision from sh.helm.release.v1.<r>.v<N>.
func helmRecordName(name string) (string, int, bool) {
	rest, ok := strings.CutPrefix(name, "sh.helm.release.v1.")
	if !ok {
		return "", 0, false
	}
	i := strings.LastIndex(rest, ".v")
	if i <= 0 {
		return "", 0, false
	}
	n, err := strconv.Atoi(rest[i+2:])
	if err != nil || n < 0 || strconv.Itoa(n) != rest[i+2:] {
		return "", 0, false
	}
	return rest[:i], n, true
}

// helmRecord is KB154: a write of a Helm release record that changes what
// the record tells Helm. Helm acts on the stored record later, with
// whoever runs it: the person's own `helm upgrade` deletes the objects it
// lists that the new chart lacks, `rollback` re-applies them, `uninstall`
// deletes them and runs its hooks (R4-C1 of the round-4 review: a record
// forged under a release grant deleted configmap/victim on the person's
// upgrade, and its pre-delete hook ran on the person's uninstall). Only a
// rewrite that keeps everything but the status has no finding.
func (c *checker) helmRecord() {
	r := c.in.Req
	if r.GroupResource() != "secrets" || r.Verb != "create" && r.Verb != "update" && r.Verb != "patch" {
		return
	}
	before, after := c.in.Sim.Before, c.in.Sim.After
	if after == nil || kobj.Str(after, "type") != HelmRecordType {
		return
	}
	name := kobj.Name(after)
	tells := "this record tells Helm (yours too, next time you run it) to manage, delete or run things you have not been shown here"
	a, err := DecodeHelmRecord(after)
	if err != nil {
		c.add("KB154", "%s: kube-belay cannot read it (%s), so it cannot show what Helm will act on; record %s", tells, err.Error(), safeText(name, 120))
		return
	}
	var wrong []string
	rel, rev, ok := helmRecordName(name)
	switch {
	case !ok:
		wrong = append(wrong, "its name is not sh.helm.release.v1.<release>.v<N>")
	default:
		if a.Name != rel {
			wrong = append(wrong, fmt.Sprintf("it says release %s, its name says %s", safeText(a.Name, 60), safeText(rel, 60)))
		}
		if a.Version != rev {
			wrong = append(wrong, fmt.Sprintf("it says revision %d, its name says %d", a.Version, rev))
		}
	}
	if a.Namespace != kobj.Namespace(after) {
		wrong = append(wrong, fmt.Sprintf("it says namespace %s, it is stored in %s", safeText(a.Namespace, 63), safeText(kobj.Namespace(after), 63)))
	}
	labels := kobj.StringMap(after, "metadata", "labels")
	for k, want := range map[string]string{"owner": "helm", "name": a.Name, "status": a.Status, "version": strconv.Itoa(a.Version)} {
		if labels[k] != want {
			wrong = append(wrong, fmt.Sprintf("label %s=%s, the record says %s", k, safeText(labels[k], 40), safeText(want, 40)))
		}
	}
	sort.Strings(wrong)
	var b *HelmRelease
	if before != nil && kobj.Str(before, "type") == HelmRecordType {
		b, _ = DecodeHelmRecord(before)
	}
	if b != nil && a.SameContent(b) && len(wrong) == 0 {
		return // Helm's status rewrite: nothing new to act on
	}
	var parts []string
	if len(wrong) > 0 {
		parts = append(parts, "it does not match itself ("+strings.Join(wrong, "; ")+")")
	}
	objs, hooks := a.Objects, a.Hooks
	what := "it lists"
	if b != nil {
		objs, hooks = added(b.Objects, a.Objects), added(b.Hooks, a.Hooks)
		what = "compared with the stored record it adds"
		if gone := added(a.Objects, b.Objects); len(gone) > 0 {
			parts = append(parts, "it no longer lists "+listOf(gone, 20))
		}
		if gone := added(a.Hooks, b.Hooks); len(gone) > 0 {
			parts = append(parts, "it drops the hooks "+listOf(gone, 10))
		}
		if len(objs) == 0 && len(hooks) == 0 && len(parts) == 0 {
			parts = append(parts, "the same objects and hooks, but other content (chart, values or the manifests' text) changes")
		}
	}
	if len(objs) > 0 || b == nil {
		parts = append(parts, fmt.Sprintf("%s %d object(s): %s", what, len(objs), orNone(listOf(objs, 30))))
	}
	if len(hooks) > 0 || b == nil {
		parts = append(parts, fmt.Sprintf("hooks: %s", orNone(listOf(hooks, 10))))
	}
	if a.Unreadable > 0 {
		parts = append(parts, fmt.Sprintf("%d manifest document(s) kube-belay could not read", a.Unreadable))
	}
	c.add("KB154", "%s: release %s, revision %d, status %s; %s. Helm's next upgrade of this release deletes listed objects the new chart lacks, rollback re-applies them, uninstall deletes them and runs the hooks, with the credentials of whoever runs Helm",
		tells, safeText(a.Name, 100), a.Version, safeText(a.Status, 30), strings.Join(parts, "; "))
}

// added is what is in b but not in a.
func added(a, b []string) []string {
	have := map[string]int{}
	for _, s := range a {
		have[s]++
	}
	var out []string
	for _, s := range b {
		if have[s] > 0 {
			have[s]--
			continue
		}
		out = append(out, s)
	}
	return out
}

func listOf(l []string, n int) string {
	more := ""
	if len(l) > n {
		more = fmt.Sprintf(" and %d more", len(l)-n)
		l = l[:n]
	}
	return safeText(strings.Join(l, ", "), 1500) + more
}
