package approve

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
)

// Facts are the few lines a person needs to judge a new object: what it
// runs, as whom, with which access to the node. They come from the API
// server's dry-run answer (after defaulting and mutation), not from the
// agent's manifest.
func Facts(obj map[string]any) []string {
	if obj == nil {
		return nil
	}
	s := consequence.SafeText
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	kind := kobj.Kind(obj)
	switch kind {
	case "Deployment", "StatefulSet", "ReplicaSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicationController":
		if r, ok := kobj.Int(obj, "spec", "replicas"); ok {
			add("replicas: %d", r)
		}
		if sch := kobj.Str(obj, "spec", "schedule"); sch != "" {
			add("schedule: %s", s(sch, 60))
		}
		out = append(out, podFacts(podSpec(obj))...)
	case "Service":
		t := kobj.Str(obj, "spec", "type")
		if t == "" {
			t = "ClusterIP"
		}
		var ports []string
		for _, p := range kobj.Slice(obj, "spec", "ports") {
			port := kobj.Str(p, "port")
			if tp := kobj.Str(p, "targetPort"); tp != "" && tp != port {
				port += "→" + tp
			}
			if np := kobj.Str(p, "nodePort"); np != "" {
				port += " (node port " + np + ")"
			}
			ports = append(ports, port)
		}
		add("type %s, ports %s, selects %s", s(t, 30), s(orDash(strings.Join(ports, ", ")), 120), s(selector(kobj.StringMap(obj, "spec", "selector")), 120))
	case "ConfigMap":
		add("keys: %s", s(orDash(strings.Join(keysOf(kobj.Map(obj, "data")), ", ")), 200))
	case "Secret":
		add("type %s, keys: %s (values not shown)", s(kobj.Str(obj, "type"), 60), s(orDash(strings.Join(append(keysOf(kobj.Map(obj, "data")), keysOf(kobj.Map(obj, "stringData"))...), ", ")), 200))
	case "PersistentVolumeClaim":
		add("size %s, storage class %s", s(kobj.Str(obj, "spec", "resources", "requests", "storage"), 20), s(orDash(kobj.Str(obj, "spec", "storageClassName")), 60))
	case "Ingress":
		var hosts []string
		for _, r := range kobj.Slice(obj, "spec", "rules") {
			if h := kobj.Str(r, "host"); h != "" {
				hosts = append(hosts, h)
			}
		}
		add("hosts: %s", s(orDash(strings.Join(hosts, ", ")), 200))
	case "RoleBinding", "ClusterRoleBinding":
		var subj []string
		for _, sb := range kobj.Slice(obj, "subjects") {
			subj = append(subj, kobj.Str(sb, "kind")+" "+kobj.Str(sb, "name"))
		}
		add("grants %s %s to %s", s(kobj.Str(obj, "roleRef", "kind"), 20), s(kobj.Str(obj, "roleRef", "name"), 100), s(orDash(strings.Join(subj, ", ")), 200))
	case "Role", "ClusterRole":
		add("%d rule(s)", len(kobj.Slice(obj, "rules")))
	}
	return out
}

func podSpec(obj map[string]any) map[string]any {
	switch kobj.Kind(obj) {
	case "Pod":
		return kobj.Map(obj, "spec")
	case "CronJob":
		return kobj.Map(obj, "spec", "jobTemplate", "spec", "template", "spec")
	}
	return kobj.Map(obj, "spec", "template", "spec")
}

// podFacts are the lines about a pod spec: images, service account, ports,
// and everything that reaches past the container.
func podFacts(spec map[string]any) []string {
	if spec == nil {
		return nil
	}
	s := consequence.SafeText
	var out []string
	var images, ports []string
	var risky []string
	for _, list := range []string{"initContainers", "containers"} {
		for _, c := range kobj.Slice(spec, list) {
			name := kobj.Str(c, "name")
			img := kobj.Str(c, "image")
			if list == "initContainers" {
				name += " (init)"
			}
			images = append(images, name+"="+img)
			for _, p := range kobj.Slice(c, "ports") {
				ports = append(ports, kobj.Str(p, "containerPort"))
			}
			if kobj.Get(c, "securityContext", "privileged") == true {
				risky = append(risky, "container "+name+" is privileged")
			}
			if kobj.Get(c, "securityContext", "allowPrivilegeEscalation") == true {
				risky = append(risky, "container "+name+" may escalate privileges")
			}
			if caps := kobj.Slice(c, "securityContext", "capabilities", "add"); len(caps) > 0 {
				var cs []string
				for _, x := range caps {
					cs = append(cs, fmt.Sprint(x))
				}
				risky = append(risky, "container "+name+" adds capabilities "+strings.Join(cs, ","))
			}
			if u, ok := kobj.Int(c, "securityContext", "runAsUser"); ok && u == 0 {
				risky = append(risky, "container "+name+" runs as root (runAsUser 0)")
			}
		}
	}
	out = append(out, "images: "+s(orDash(strings.Join(images, ", ")), 240))
	sa := kobj.Str(spec, "serviceAccountName")
	if sa == "" {
		sa = "default"
	}
	line := "service account " + s(sa, 100)
	if kobj.Get(spec, "automountServiceAccountToken") == false {
		line += " (token not mounted)"
	}
	if len(ports) > 0 {
		line += ", ports " + s(strings.Join(ports, ", "), 80)
	}
	out = append(out, line)
	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if kobj.Get(spec, f) == true {
			risky = append(risky, f+": true")
		}
	}
	var secrets []string
	for _, v := range kobj.Slice(spec, "volumes") {
		if p := kobj.Str(v, "hostPath", "path"); p != "" {
			risky = append(risky, "mounts the node's "+p+" (hostPath)")
		}
		if sn := kobj.Str(v, "secret", "secretName"); sn != "" {
			secrets = append(secrets, sn)
		}
	}
	if u, ok := kobj.Int(spec, "securityContext", "runAsUser"); ok && u == 0 {
		risky = append(risky, "the pod runs as root (runAsUser 0)")
	}
	if n := kobj.Str(spec, "nodeName"); n != "" {
		risky = append(risky, "pinned to node "+n)
	}
	if len(secrets) > 0 {
		sort.Strings(secrets)
		out = append(out, "mounts Secret(s) "+s(strings.Join(secrets, ", "), 160))
	}
	for _, r := range risky {
		out = append(out, "⚠ "+s(r, 160))
	}
	return out
}

func selector(m map[string]string) string {
	if len(m) == 0 {
		return "(no selector)"
	}
	var parts []string
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func keysOf(m map[string]any) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func orDash(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// HelmRelease says which Helm release a request of a client's Helm release
// records belongs to: a Secret named sh.helm.release.v1.<release>.v<N>
// (read, created, changed or deleted), or a list of Secrets selected by
// owner=helm,name=<release>. Only these: an annotation or label on some
// other object never makes a request Helm's (R3-C1 of the round-3 review:
// a yes to a ConfigMap the agent annotated with a release opened that
// release's records). Nothing here trusts the User-Agent. record is always
// true when ok is; it is kept so callers read as before.
func HelmRelease(r *classify.Request, obj map[string]any) (release, ns string, record, ok bool) {
	if r.GroupResource() != "secrets" || r.Namespace == "" || r.Subresource != "" {
		return "", "", false, false
	}
	name := r.Name
	if name == "" {
		name = r.CreateName
	}
	if name == "" && obj != nil && r.Verb == "create" {
		name = kobj.Name(obj)
	}
	if name != "" {
		if rel, ok := helmRecordRelease(name); ok {
			return rel, r.Namespace, true, true
		}
		return "", "", false, false
	}
	if r.Verb != "list" {
		return "", "", false, false // a watch of records is asked like any watch of Secrets
	}
	q, _ := url.ParseQuery(r.RawQuery)
	owner, rel := false, ""
	for _, part := range strings.Split(q.Get("labelSelector"), ",") {
		k, v, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(part), "==", "="), "=")
		switch k {
		case "owner":
			owner = v == "helm"
		case "name":
			rel = v
		}
	}
	if owner && rel != "" {
		return rel, r.Namespace, true, true
	}
	return "", "", false, false
}

// HelmRecordType is the type of Helm 3 and 4 release records.
const HelmRecordType = consequence.HelmRecordType

// helmRecordRelease reads the release from a record name
// sh.helm.release.v1.<release>.v<N> (N digits).
func helmRecordRelease(name string) (string, bool) {
	rest, found := strings.CutPrefix(name, "sh.helm.release.v1.")
	if !found {
		return "", false
	}
	i := strings.LastIndex(rest, ".v")
	if i <= 0 || i+2 >= len(rest) {
		return "", false
	}
	for _, c := range rest[i+2:] {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return rest[:i], true
}

// GenuineHelmRecord reports whether obj is a real release record of
// release in namespace ns: named sh.helm.release.v1.<release>.v<N>, of type
// helm.sh/release.v1, in ns. Only such Secrets reach the agent's Helm with
// their values under a release grant; a Secret merely labelled owner=helm
// is an ordinary Secret.
func GenuineHelmRecord(obj map[string]any, release, ns string) bool {
	rel, ok := helmRecordRelease(kobj.Name(obj))
	return ok && rel == release && kobj.Str(obj, "type") == HelmRecordType && kobj.Namespace(obj) == ns
}

// HelmNote says what a request is when it is Helm bookkeeping: the
// release records Helm keeps as Secrets (sh.helm.release.v1.<name>.v<N>,
// label owner=helm). "" for anything else.
func HelmNote(r *classify.Request, after map[string]any) string {
	if r.GroupResource() != "secrets" {
		return ""
	}
	name := r.Name
	if name == "" {
		name = kobj.Name(after)
	}
	if rest, ok := strings.CutPrefix(name, "sh.helm.release.v1."); ok {
		rel, rev := rest, ""
		if i := strings.LastIndex(rest, ".v"); i > 0 {
			rel, rev = rest[:i], rest[i+2:]
		}
		return fmt.Sprintf("a Helm release record of release %s, revision %s, written by this client: Helm bookkeeping that holds the chart's rendered manifests and values (not a Secret your app uses), and that Helm, yours included, acts on later", consequence.SafeText(rel, 100), consequence.SafeText(rev, 10))
	}
	if (r.Verb == "list" || r.Verb == "watch") && strings.Contains(r.RawQuery, "owner%3Dhelm") {
		return "Helm reading its release records (owner=helm): they hold the values of every Helm release in this namespace"
	}
	return ""
}
