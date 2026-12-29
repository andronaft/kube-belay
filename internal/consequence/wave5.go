package consequence

import (
	"fmt"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
)

// The v0.5.0 rules (KB136–KB140, KB144, KB145): writes that stop traffic,
// pods, jobs or access, or that arm a later loss of data, and that said "no
// known risk" before.

// ---- a volume or claim loses its protection (KB136) --------------------------

func (c *checker) reclaimPolicy(before, after map[string]any) {
	if before == nil {
		return
	}
	name := safeText(kobj.Name(after), 253)
	switch kobj.Kind(after) {
	case "PersistentVolume":
		const field = "persistentVolumeReclaimPolicy"
		old := kobj.Str(before, "spec", field)
		if kobj.Str(after, "spec", field) != "Delete" || old == "Delete" {
			return
		}
		claim := ""
		if n := kobj.Str(before, "spec", "claimRef", "name"); n != "" {
			claim = " (claim " + safeText(kobj.Str(before, "spec", "claimRef", "namespace")+"/"+n, 200) + ")"
		}
		// A volume made by hand may have nobody who deletes its disk (NFS,
		// local, many CSI volumes): it then goes to Failed and the data stays.
		goes := "the disk and its data are deleted"
		if kobj.StringMap(before, "metadata", "annotations")["pv.kubernetes.io/provisioned-by"] == "" {
			goes = "the disk and its data may be deleted (the volume names no provisioner, so kube-belay cannot tell)"
		}
		if ph := kobj.Str(before, "status", "phase"); ph == "Released" || ph == "Failed" {
			// Its claim is gone already: the volume is reclaimed now.
			c.addSev("KB136", Critical, nil, "the reclaim policy of PersistentVolume %s%s changes %s → Delete, and its claim is already gone (%s): %s at once", name, claim, safeText(orNone(old), 30), ph, goes)
			return
		}
		c.add("KB136", "the reclaim policy of PersistentVolume %s%s changes %s → Delete: when its claim is deleted, %s with it", name, claim, safeText(orNone(old), 30), goes)
	case "StatefulSet":
		var parts []string
		for _, f := range []struct{ field, when string }{
			{"whenDeleted", "deleting the StatefulSet"},
			{"whenScaled", "scaling it down"},
		} {
			path := []string{"spec", "persistentVolumeClaimRetentionPolicy", f.field}
			if kobj.Str(after, path...) == "Delete" && kobj.Str(before, path...) != "Delete" {
				parts = append(parts, fmt.Sprintf("%s is now Delete, so %s also deletes its PersistentVolumeClaims", f.field, f.when))
			}
		}
		if len(parts) > 0 {
			c.add("KB136", "statefulset/%s no longer keeps its claims: %s", name, strings.Join(parts, "; "))
		}
	}
}

// ---- traffic from outside loses its way in (KB137) ---------------------------

func (c *checker) routesDeleted(objs []map[string]any) {
	kind := classify.Singular(c.in.Req.Resource)
	var names, hosts []string
	seen, all := map[string]bool{}, false
	host := func(h string) {
		if h == "" {
			all = true // no host is every host
		} else if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	for _, o := range objs {
		names = append(names, kobj.Name(o))
		for _, r := range kobj.Slice(o, "spec", "rules") {
			host(kobj.Str(r, "host")) // Ingress
		}
		if kobj.Get(o, "spec", "defaultBackend") != nil {
			all = true
		}
		for _, h := range stringsOf(kobj.Slice(o, "spec", "hostnames")) {
			host(h) // a Gateway API route
		}
		for _, l := range kobj.Slice(o, "spec", "listeners") {
			host(kobj.Str(l, "hostname")) // Gateway
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	sort.Strings(hosts)
	what := "the hosts it serves"
	if len(hosts) > 0 {
		what = nameList(hosts, 5)
		if all {
			what += " and any other host"
		}
	}
	c.add("KB137", "deletes %s %s: requests for %s no longer reach a Service through it", kind, nameList(names, 3), what)
}

// ---- something running pods need is deleted (KB138) --------------------------

func (c *checker) usedDeleted(objs []map[string]any) {
	u := c.in.Uses
	if u == nil || len(objs) == 0 {
		return
	}
	kind := classify.Singular(c.in.Req.Resource)
	var used, pull []string
	for _, n := range objNames(objs) {
		if p := u.Pull[n]; p > 0 {
			pull = append(pull, fmt.Sprintf("%s (%d pod(s))", safeText(n, 253), p))
		}
		if p := u.Pods[n]; p > 0 {
			used = append(used, fmt.Sprintf("%s (%d pod(s))", safeText(n, 253), p))
		}
	}
	if len(used) == 0 && len(pull) > 0 {
		c.addSev("KB138", Warn, nil, "deletes secret that pods use now to pull their images: %s; a new pod whose image is private, and not on its node yet, does not start", nameList(pull, 5))
		return
	}
	if len(used) == 0 {
		if !u.Known {
			c.addSev("KB138", Info, nil, "kube-belay could not list every pod of namespace %s, so it cannot tell whether one needs this %s", safeText(c.in.Req.Namespace, 63), kind)
		}
		return
	}
	then := "running containers go on, but a new pod that needs it does not start (a rollout, a scale-up, a move to another node)"
	if c.in.Req.Resource == "serviceaccounts" {
		then = "the API server refuses their tokens from then on, also when an account of the same name is created again, and no pod can be created with it until there is one"
	}
	c.add("KB138", "deletes %s that pods use now: %s; %s", kind, nameList(used, 5), then)
}

// ---- a job stops, or is not started any more (KB139) -------------------------

func (c *checker) suspended(before, after map[string]any) {
	if before == nil || kobj.Get(after, "spec", "suspend") != true || kobj.Get(before, "spec", "suspend") == true {
		return
	}
	for _, cond := range kobj.Slice(before, "status", "conditions") {
		if t := kobj.Str(cond, "type"); (t == "Complete" || t == "Failed") && kobj.Str(cond, "status") == "True" {
			return // a finished Job starts nothing anyway
		}
	}
	name := safeText(kobj.Name(after), 253)
	switch kobj.Kind(after) {
	case "CronJob":
		c.addSev("KB139", Warn, nil, "suspends cronjob/%s (schedule %s): no new job starts until somebody resumes it; jobs already running go on", name, safeText(kobj.Str(after, "spec", "schedule"), 60))
	case "Job":
		n, _ := kobj.Int(before, "status", "active")
		if n == 0 {
			c.addSev("KB139", Warn, nil, "suspends job/%s: it starts no pods until somebody resumes it", name)
			return
		}
		c.add("KB139", "suspends job/%s: its %d active pod(s) are stopped, and the work they had not finished starts over when it is resumed", name, n)
	}
}

// ---- a DaemonSet leaves nodes (KB140) ----------------------------------------

func (c *checker) daemonSetNodes(before, after map[string]any) {
	if before == nil || kobj.Kind(after) != "DaemonSet" {
		return
	}
	n, counted := kobj.Int(before, "status", "currentNumberScheduled")
	if counted && n == 0 && observed(before) {
		return // it runs nowhere
	}
	path := []string{"spec", "template", "spec"}
	old := kobj.StringMap(before, append(path, "nodeSelector")...)
	var parts []string
	cur := kobj.StringMap(after, append(path, "nodeSelector")...)
	for k, v := range cur {
		if o, had := old[k]; !had || o != v {
			parts = append(parts, safeText(k+"="+v, 120))
		}
	}
	sort.Strings(parts)
	var why []string
	if l := c.in.NodesLeft; len(parts) > 0 && (l == nil || !l.Known || l.Nodes > 0) {
		w := "nodes must now have the label " + strings.Join(parts, ", ")
		if l != nil && l.Nodes > 0 {
			w += fmt.Sprintf(" (%d of the nodes its nodeSelector picked do not)", l.Nodes)
		}
		why = append(why, w)
	}
	aff := append(path, "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution")
	if narrower(kobj.Get(before, aff...), kobj.Get(after, aff...)) {
		why = append(why, "its required node affinity changes")
	}
	if len(why) == 0 {
		return
	}
	now := ""
	if counted {
		now = fmt.Sprintf(" (it runs on %d node(s) now)", n)
	}
	c.add("KB140", "daemonset/%s may leave nodes%s: %s; its pods on nodes that do not match are stopped", safeText(kobj.Name(after), 253), now, strings.Join(why, ", and "))
}

// observed reports whether the controller has written this status (a new
// DaemonSet has all zeros).
func observed(o map[string]any) bool {
	g, _ := kobj.Int(o, "status", "observedGeneration")
	return g > 0
}

// narrower reports whether a required node affinity may match fewer nodes
// than the one before. The terms are ORed and the expressions of a term
// ANDed, so it is not narrower when every old term still has a term that
// asks for no more than it did.
func narrower(before, after any) bool {
	if after == nil {
		return false
	}
	if before == nil {
		return true
	}
	for _, o := range kobj.Slice(before, "nodeSelectorTerms") {
		kept := false
		for _, n := range kobj.Slice(after, "nodeSelectorTerms") {
			kept = kept || asksNoMore(o, n)
		}
		if !kept {
			return true
		}
	}
	return false
}

func asksNoMore(old, cur any) bool {
	total := 0
	for _, f := range []string{"matchExpressions", "matchFields"} {
		for _, n := range kobj.Slice(cur, f) {
			total++
			held := false
			for _, o := range kobj.Slice(old, f) {
				held = held || implies(o, n)
			}
			if !held {
				return false
			}
		}
	}
	return total > 0 // an empty term matches no node
}

// implies reports whether every node that meets requirement o meets n.
func implies(o, n any) bool {
	op := kobj.Str(n, "operator")
	if kobj.Str(o, "key") != kobj.Str(n, "key") || kobj.Str(o, "operator") != op {
		return false
	}
	ov, nv := stringsOf(kobj.Slice(o, "values")), stringsOf(kobj.Slice(n, "values"))
	switch op {
	case "In":
		return subset(ov, nv)
	case "NotIn":
		return subset(nv, ov)
	case "Exists", "DoesNotExist":
		return true
	}
	return strings.Join(ov, ",") == strings.Join(nv, ",") // Gt, Lt
}

func subset(a, b []string) bool {
	for _, s := range a {
		if !contains(b, s) {
			return false
		}
	}
	return true
}

// ---- a CRD version goes away (KB144) -----------------------------------------

func servedVersions(crd map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, v := range kobj.Slice(crd, "spec", "versions") {
		if kobj.Get(v, "served") == true {
			out[kobj.Str(v, "name")] = true
		}
	}
	return out
}

func (c *checker) crdVersions(before, after map[string]any) {
	if before == nil || kobj.Kind(after) != "CustomResourceDefinition" {
		return
	}
	left := servedVersions(after)
	var gone []string
	for v := range servedVersions(before) {
		if !left[v] {
			gone = append(gone, v)
		}
	}
	if len(gone) == 0 {
		return
	}
	sort.Strings(gone)
	c.add("KB144", "CustomResourceDefinition %s no longer serves version %s: every client and controller that uses it gets 404", safeText(kobj.Name(after), 253), nameList(gone, 5))
}

// ---- access is taken away (KB145) --------------------------------------------

func subjectNames(o map[string]any) []string {
	var out []string
	for _, s := range kobj.Slice(o, "subjects") {
		out = append(out, subjectName(s))
	}
	return out
}

func subjectName(s any) string {
	n := plainName(kobj.Str(s, "name"))
	if ns := kobj.Str(s, "namespace"); ns != "" {
		n = plainName(ns) + "/" + n
	}
	return safeText(kobj.Str(s, "kind"), 30) + " " + n
}

// subjectKey is a subject uncut, to compare (a shown name is cut).
func subjectKey(s any) string {
	return kobj.Str(s, "kind") + "\x00" + kobj.Str(s, "namespace") + "\x00" + kobj.Str(s, "name")
}

func (c *checker) accessDeleted(objs []map[string]any) {
	names := objNames(objs)
	if len(names) == 0 {
		return
	}
	kind := classify.Singular(c.in.Req.Resource)
	switch c.in.Req.Resource {
	case "roles", "clusterroles":
		c.add("KB145", "deletes %s %s: every binding that names it grants nothing from then on", kind, nameList(names, 3))
	case "rolebindings", "clusterrolebindings":
		var who []string
		for _, o := range objs {
			who = append(who, subjectNames(o)...)
		}
		if len(who) == 0 {
			return // it bound nobody
		}
		role := "they grant"
		if len(objs) == 1 {
			role = safeText(kobj.Str(objs[0], "roleRef", "kind"), 30) + " " + plainName(kobj.Str(objs[0], "roleRef", "name")) + " grants"
		}
		c.add("KB145", "deletes %s %s: %s lose(s) what %s, unless another binding grants it too", kind, nameList(names, 3), nameList(who, 5), role)
	}
}

func (c *checker) subjectsRemoved(before, after map[string]any) {
	r := c.in.Req.GroupResource()
	if before == nil || r != "rbac.authorization.k8s.io/rolebindings" && r != "rbac.authorization.k8s.io/clusterrolebindings" {
		return
	}
	left := map[string]bool{}
	for _, s := range kobj.Slice(after, "subjects") {
		left[subjectKey(s)] = true
	}
	var gone []string
	for _, s := range kobj.Slice(before, "subjects") {
		if !left[subjectKey(s)] {
			gone = append(gone, subjectName(s))
		}
	}
	if len(gone) > 0 {
		c.add("KB145", "%s %s no longer binds %s: they lose what it grants, unless another binding grants it too", classify.Singular(c.in.Req.Resource), safeText(kobj.Name(after), 253), nameList(gone, 5))
	}
}
