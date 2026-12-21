package consequence

import (
	"fmt"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// What a pod is handed when it starts: the Secrets its containers can read
// (KB142) and what the cluster lets its service account do (KB143). Both
// said "no known risk" before, and both are ways around a guard kube-belay
// has elsewhere: a Secret read asks, a pod that prints the Secret to its
// log did not say so; a binding to cluster-admin is critical, a pod that
// runs as an account already bound to it was a plain create (C1 of the
// threat model).

// ---- Secrets a container can read (KB142) ------------------------------------

// secretRefs is what one container reads: Secret name → its keys, where the
// key "" stands for all of them.
type secretRefs map[string]map[string]bool

func (s secretRefs) add(name, key string) {
	if name == "" {
		return
	}
	if s[name] == nil {
		s[name] = map[string]bool{}
	}
	s[name][key] = true
}

// items adds the keys a volume source picks, or all of them.
func (s secretRefs) items(name string, items []any) {
	if len(items) == 0 {
		s.add(name, "")
	}
	for _, it := range items {
		s.add(name, kobj.Str(it, "key"))
	}
}

// containerSecrets lists the Secrets a container of a pod spec reads: env,
// envFrom, and the secret and projected volumes it mounts. An
// imagePullSecret is the kubelet's, no container sees it.
func containerSecrets(spec map[string]any, ct any) secretRefs {
	out := secretRefs{}
	for _, e := range kobj.Slice(ct, "env") {
		out.add(kobj.Str(e, "valueFrom", "secretKeyRef", "name"), kobj.Str(e, "valueFrom", "secretKeyRef", "key"))
	}
	for _, e := range kobj.Slice(ct, "envFrom") {
		out.add(kobj.Str(e, "secretRef", "name"), "")
	}
	vols := kobj.Slice(spec, "volumes")
	for _, m := range kobj.Slice(ct, "volumeMounts") {
		v := byName(vols, kobj.Str(m, "name"))
		if v == nil {
			continue
		}
		out.items(kobj.Str(v, "secret", "secretName"), kobj.Slice(v, "secret", "items"))
		for _, src := range kobj.Slice(v, "projected", "sources") {
			out.items(kobj.Str(src, "secret", "name"), kobj.Slice(src, "secret", "items"))
		}
	}
	return out
}

// podSecrets is KB142: a container that can read a Secret, or a key of one,
// that the container of that name could not read before the write.
func (c *checker) podSecrets(before, after map[string]any) {
	spec, old := PodSpecOf(after), PodSpecOf(before)
	var parts []string
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		for _, ct := range kobj.Slice(spec, list) {
			had := secretRefs{}
			if oc := byName(kobj.Slice(old, list), kobj.Str(ct, "name")); oc != nil {
				had = containerSecrets(old, oc)
			}
			refs := containerSecrets(spec, ct)
			names := make([]string, 0, len(refs))
			for n := range refs {
				names = append(names, n)
			}
			sort.Strings(names)
			var fresh []string
			for _, n := range names {
				if had[n][""] {
					continue
				}
				if refs[n][""] {
					fresh = append(fresh, plainName(n)+" (all keys)")
					continue
				}
				var ks []string
				for k := range refs[n] {
					if !had[n][k] {
						ks = append(ks, plainName(k))
					}
				}
				if len(ks) > 0 {
					sort.Strings(ks)
					fresh = append(fresh, plainName(n)+" (key "+nameList(ks, 5)+")")
				}
			}
			if len(fresh) > 0 {
				parts = append(parts, "container "+safeText(kobj.Str(ct, "name"), 63)+" can now read Secret "+nameList(fresh, 5))
			}
		}
	}
	if len(parts) == 0 {
		return
	}
	more := ""
	if len(parts) > 5 {
		more = fmt.Sprintf("; and %d more container(s)", len(parts)-5)
		parts = parts[:5]
	}
	c.add("KB142", "%s%s: what it prints of them ends up in the pod's log, and reading a log does not ask unless your policy says so", strings.Join(parts, "; "), more)
}

// ---- what the service account may do (KB143) ---------------------------------

// RunsAs is the service account whose token the pods of obj hold ("" when
// obj has no pod spec, or its pods get no token).
func RunsAs(obj map[string]any) string {
	spec := PodSpecOf(obj)
	if spec == nil {
		return ""
	}
	if kobj.Get(spec, "automountServiceAccountToken") == false {
		if !projectsToken(spec) {
			return ""
		}
	}
	for _, f := range []string{"serviceAccountName", "serviceAccount"} {
		if n := kobj.Str(spec, f); n != "" {
			return n
		}
	}
	return "default"
}

// projectsToken reports whether a pod spec mounts a token the API server
// takes. One made for somebody else (audience vault, sts.amazonaws.com) is
// not one.
func projectsToken(spec map[string]any) bool {
	for _, v := range kobj.Slice(spec, "volumes") {
		for _, src := range kobj.Slice(v, "projected", "sources") {
			if kobj.Map(src, "serviceAccountToken") == nil {
				continue
			}
			if aud := kobj.Str(src, "serviceAccountToken", "audience"); aud == "" || strings.Contains(aud, "kubernetes.default") {
				return true
			}
		}
	}
	return false
}

// AsksForToken reports whether the pod spec of obj itself asks for a token,
// whatever its service account says.
func AsksForToken(obj map[string]any) bool {
	spec := PodSpecOf(obj)
	return kobj.Get(spec, "automountServiceAccountToken") == true || projectsToken(spec)
}

// plainName shows a name as it is when it looks like one, and else quoted,
// with "kube-belay" in it defused: the API server takes any text as a
// volume's secretName, and a role name may hold spaces, so a name could
// read as kube-belay's own words.
func plainName(s string) string {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-._:", r) {
			return "\"" + safeText(strings.ReplaceAll(textsafe.Defuse(s), "\"", "'"), 120) + "\""
		}
	}
	return safeText(s, 120)
}

// NewAccount is the service account the pods of after run as when that is
// new with this write: a created object, or a changed account ("" else).
func NewAccount(before, after map[string]any) string {
	sa := RunsAs(after)
	if before != nil && sa == RunsAs(before) {
		return ""
	}
	return sa
}

// podAccount is KB143. It judges the roles bound to the account with the
// table KB131 uses. High at most: the power was handed out before, this
// write starts code that has it.
func (c *checker) podAccount(before, after map[string]any) {
	p := c.in.Account
	if p == nil || NewAccount(before, after) != p.Name {
		return
	}
	who := safeText(p.Namespace, 63) + "/" + safeText(p.Name, 120)
	type grant struct {
		text string
		sev  Severity
	}
	var grants []grant
	unknown := p.Unknown
	for _, g := range p.Grants {
		why, sev := "", Severity("")
		if w, ok := powerfulRoles[g.RoleName]; ok && g.RoleKind == "ClusterRole" {
			why, sev = w, Critical
		} else if g.Role != nil {
			why, sev = dangerSummary(dangers(g.Role))
		} else if unknown == "" {
			unknown = "could not read " + g.RoleKind + " " + plainName(g.RoleName)
		}
		if sev == "" {
			continue
		}
		where := "the whole cluster"
		if g.Namespace != "" {
			where = "namespace " + g.Namespace
		}
		grants = append(grants, grant{fmt.Sprintf("%s %s in %s (%s)", safeText(g.RoleKind, 20), plainName(g.RoleName), safeText(where, 80), safeText(why, 200)), sev})
	}
	if len(grants) == 0 {
		if unknown != "" {
			c.addSev("KB143", Info, nil, "its pods run as service account %s; kube-belay %s, so it cannot tell what that account may do", who, safeText(unknown, 200))
		}
		return
	}
	sort.SliceStable(grants, func(i, j int) bool { return grants[i].sev.Rank() > grants[j].sev.Rank() })
	var parts []string
	for i, g := range grants {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(grants)-3))
			break
		}
		parts = append(parts, g.text)
	}
	atLeast := ""
	if unknown != "" {
		atLeast = "at least "
	}
	c.add("KB143", "its pods run as service account %s, which holds %s%s: the code in them can do all of that, without passing through kube-belay", who, atLeast, strings.Join(parts, "; "))
}
