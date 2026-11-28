// Package consequence turns a dry run and a blast radius into findings:
// plain-words statements about what a write really does. Every rule is
// code over facts; no model is involved.
package consequence

import (
	"fmt"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// Severity of a finding.
type Severity string

const (
	Info     Severity = "info"
	Warn     Severity = "warn"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Rank orders severities: info 1 … critical 4; unknown 0.
func (s Severity) Rank() int {
	switch s {
	case Info:
		return 1
	case Warn:
		return 2
	case High:
		return 3
	case Critical:
		return 4
	}
	return 0
}

// Finding is one consequence of a write.
type Finding struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"sev"`
	Message  string   `json:"msg"`
}

// RuleInfo describes a rule.
type RuleInfo struct {
	ID          string
	Name        string
	Severity    Severity
	Description string
}

// Rules lists every rule kube-belay v0.1 ships. Each has tests.
var Rules = []RuleInfo{
	{"KB101", "delete-namespace", Critical, "Deleting a Namespace deletes everything in it; the finding counts the objects by kind."},
	{"KB102", "delete-data", Critical, "A PVC or PV is deleted (directly or with its owner or namespace) and its volume has reclaim policy Delete: the data is destroyed."},
	{"KB103", "delete-crd", Critical, "Deleting a CustomResourceDefinition deletes every object of that kind in every namespace."},
	{"KB104", "stops-pods", High, "A delete stops pods (directly or by cascade)."},
	{"KB105", "breaks-traffic", High, "A delete leaves a Service with no pods behind it, or deletes a Service that has pods behind it."},
	{"KB106", "blast-size", High, "A delete removes more objects than the threshold (default 10)."},
	{"KB107", "orphans", Info, "propagationPolicy Orphan leaves dependents running without an owner."},
	{"KB108", "finalizers", Info, "The object has finalizers and may stay Terminating."},
	{"KB111", "selector-change", High, "A workload's spec.selector cannot change; the API server refuses it. Deleting and recreating the workload to get around it stops its pods."},
	{"KB112", "immutable-field", High, "An immutable field is changed (StatefulSet volumeClaimTemplates, Job template, Service clusterIP, PVC class, immutable ConfigMap/Secret …); the API server refuses it."},
	{"KB113", "traffic-change", High, "A Service's selector or ports change: traffic moves, and the finding counts the pods behind it before and after."},
	{"KB114", "scale-down", High, "Replicas go to 0, or drop by half or more, on the object or through /scale."},
	{"KB115", "recreate-rollout", High, "The pod template changes on a Deployment with strategy Recreate: all pods stop before new ones start."},
	{"KB116", "rolling-restart", Info, "The pod template changes: a rolling restart of the workload's pods (image changes are named)."},
	{"KB131", "rbac-escalation", Critical, "A RoleBinding or ClusterRoleBinding grants cluster-admin or admin, or a Role or ClusterRole grants * or escalate, bind, impersonate."},
	{"KB133", "secret-change", Warn, "A Secret is created, changed or deleted; keys are named, values are never shown."},
	{"KB151", "server-rejected", Info, "The API server refuses the write in a dry run; the real write would fail the same way, so nothing is sent."},
	{"KB152", "consequence-unknown", High, "kube-belay could not simulate the write (a webhook without dry-run support, a timeout, a server error)."},
	{"KB153", "server-warning", Warn, "The API server returned a warning on the dry run (Pod Security, deprecated API, a policy in warn mode)."},
}

// Planned rules from the design that v0.1 does not ship.
var Planned = []RuleInfo{
	{"KB117", "pdb-block", High, "A rollout, scale-down or eviction would violate a PodDisruptionBudget."},
	{"KB118", "removes-container-or-port", Warn, "A container, or a named port a Service targets, is removed."},
	{"KB132", "guardrail-change", Critical, "Webhook configurations, admission policies, Pod Security labels or NetworkPolicies are changed or removed."},
	{"KB134", "node-change", High, "A node is deleted, cordoned or tainted."},
	{"KB141", "privileged-pod", High, "A pod spec is privileged, uses hostPath, hostPID or hostNetwork, or adds capabilities."},
}

// Lookup returns a rule by id.
func Lookup(id string) (RuleInfo, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleInfo{}, false
}

// Config tunes the rules.
type Config struct {
	Disable    []string
	Thresholds map[string]int // KB106: objects; KB114: percent
}

func (c Config) disabled(id string) bool {
	for _, d := range c.Disable {
		if d == id {
			return true
		}
	}
	return false
}

func (c Config) threshold(id string, def int) int {
	if v, ok := c.Thresholds[id]; ok && v > 0 {
		return v
	}
	return def
}

// Input is everything the rules look at.
type Input struct {
	Req     *classify.Request
	Sim     *simulate.Simulation
	Blast   *blast.Blast   // deletes only
	Service *blast.Service // Service updates only: pods behind it before and after
}

type checker struct {
	in  *Input
	cfg Config
	out []Finding
}

func (c *checker) add(id, format string, args ...any) {
	if c.cfg.disabled(id) {
		return
	}
	r, _ := Lookup(id)
	c.out = append(c.out, Finding{ID: id, Rule: r.Name, Severity: r.Severity, Message: fmt.Sprintf(format, args...)})
}

// Evaluate runs every rule. Findings come back most severe first.
func Evaluate(in *Input, cfg Config) []Finding {
	c := &checker{in: in, cfg: cfg}
	sim := in.Sim
	if sim == nil {
		return nil
	}
	switch {
	case sim.Err != nil:
		c.add("KB152", "kube-belay could not preview this change: %s", safeText(sim.Err.Error(), 200))
	case sim.Rejected != nil:
		c.rejected()
	default:
		for _, w := range sim.Warnings {
			c.add("KB153", "the API server warns: %s", safeText(w, 200))
		}
		if in.Req.Verb == "delete" || in.Req.Verb == "deletecollection" {
			c.deletes()
		} else {
			c.updates()
		}
		c.rbac()
		c.secret()
	}
	sort.SliceStable(c.out, func(i, j int) bool { return c.out[i].Severity.Rank() > c.out[j].Severity.Rank() })
	return c.out
}

// MaxSeverity of a list ("" when empty).
func MaxSeverity(fs []Finding) Severity {
	var m Severity
	for _, f := range fs {
		if f.Severity.Rank() > m.Rank() {
			m = f.Severity
		}
	}
	return m
}

// ---- deletes ----------------------------------------------------------------

func (c *checker) deletes() {
	b := c.in.Blast
	r := c.in.Req
	if b == nil {
		return
	}
	atLeast := ""
	if b.Truncated {
		atLeast = "at least "
	}
	if r.Resource == "namespaces" && r.Group == "" && r.Subresource == "" {
		c.add("KB101", "deletes namespace %s and everything in it: %s%d objects (%s)", safeText(r.Name, 63), atLeast, b.Total-1, b.KindSummaryWithout("Namespace", 6))
	}
	for _, p := range b.PVCs {
		if !p.DataLost() {
			continue
		}
		size := ""
		if p.Size != "" {
			size = ", " + p.Size
		}
		claim := "claim " + p.Namespace + "/" + p.Name
		if p.Name == "" {
			claim = "no claim"
		}
		used := ""
		if len(p.UsedBy) > 0 {
			used = "; used by pod " + strings.Join(p.UsedBy, ", ")
		}
		c.add("KB102", "PersistentVolumeClaim data is destroyed: volume %s (%s%s) has reclaim policy Delete, so the disk and its data are deleted with it%s", p.Volume, claim, size, used)
	}
	if b.CRDKind != "" && b.CRDCount > 0 {
		c.add("KB103", "deletes CustomResourceDefinition %s and with it all %s%d %s objects in every namespace", safeText(r.Name, 100), atLeast, b.CRDCount, b.CRDKind)
	}
	if b.Pods > 0 {
		running := ""
		if b.Running > 0 {
			running = fmt.Sprintf(" (%d running now)", b.Running)
		}
		c.add("KB104", "stops %s%d pod(s)%s", atLeast, b.Pods, running)
	}
	for _, s := range b.Services {
		if b.Target.Kind == "Service" && s.Name == b.Target.Name {
			c.add("KB105", "deletes Service %s, which sends traffic to %d pod(s): clients of %s lose their connection", s.Name, s.Before, s.Name)
		} else {
			c.add("KB105", "Service %s/%s loses all %d pod(s) behind it: traffic to it stops", s.Namespace, s.Name, s.Before)
		}
	}
	if limit := c.cfg.threshold("KB106", 10); b.Total > limit {
		c.add("KB106", "deletes %s%d objects in total (more than %d)", atLeast, b.Total, limit)
	}
	if len(b.Orphans) > 0 {
		c.add("KB107", "leaves %d object(s) running without an owner (propagationPolicy Orphan): %s", len(b.Orphans), refList(b.Orphans, 5))
	}
	if len(b.Finalizers) > 0 {
		c.add("KB108", "has finalizers %s: it stays Terminating until they finish", safeText(strings.Join(b.Finalizers, ", "), 200))
	}
}

func refList(refs []blast.Ref, n int) string {
	var parts []string
	for i, r := range refs {
		if i == n {
			parts = append(parts, fmt.Sprintf("and %d more", len(refs)-n))
			break
		}
		parts = append(parts, r.String())
	}
	return strings.Join(parts, ", ")
}

// ---- rejected dry runs (immutable fields) -------------------------------------

var workloads = map[string]bool{"deployments": true, "replicasets": true, "statefulsets": true, "daemonsets": true}

func (c *checker) rejected() {
	rej := c.in.Sim.Rejected
	r := c.in.Req
	c.add("KB151", "the API server refuses this change in a dry run (HTTP %d): %s", rej.Code, safeText(rej.Message, 300))
	if rej.Status == nil || rej.Status.Details == nil {
		return
	}
	for _, cause := range rej.Status.Details.Causes {
		m := strings.ToLower(cause.Message)
		if strings.Contains(m, "updates to statefulset spec for fields other than") {
			c.add("KB112", "only replicas, template, updateStrategy and a few other fields of %s can be changed (volumeClaimTemplates, serviceName and selector cannot)", r.Target())
			continue
		}
		if !strings.Contains(m, "immutable") {
			continue
		}
		if cause.Field == "spec.selector" && workloads[r.Resource] {
			c.add("KB111", "spec.selector of %s cannot be changed. Deleting and recreating %s to get around this stops all its pods; that needs a person's decision", r.Target(), r.Name)
			continue
		}
		c.add("KB112", "%s cannot be changed on %s (immutable field)", safeText(cause.Field, 100), r.Target())
	}
}

// ---- updates (create, update, patch) -----------------------------------------

func (c *checker) updates() {
	before, after := c.in.Sim.Before, c.in.Sim.After
	if after == nil {
		return
	}
	kind := kobj.Kind(after)
	if c.in.Req.Subresource == "scale" {
		c.scale(before, after, kobj.Str(before, "kind"))
		return
	}
	if before == nil {
		return // a new object: no rollout or traffic change
	}
	switch kind {
	case "Service":
		c.service(before, after)
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		c.scale(before, after, kind)
		c.rollout(before, after, kind)
	}
}

func (c *checker) scale(before, after map[string]any, kind string) {
	oldR, ok1 := kobj.Int(before, "spec", "replicas")
	newR, ok2 := kobj.Int(after, "spec", "replicas")
	if !ok1 || !ok2 || newR >= oldR {
		return
	}
	what := c.in.Req.Target()
	if kind == "Scale" || kind == "" {
		what = classify.Singular(c.in.Req.Resource) + "/" + c.in.Req.Name
	}
	if newR == 0 {
		c.add("KB114", "scales %s from %d to 0 replicas: all its pods stop", what, oldR)
		return
	}
	pct := c.cfg.threshold("KB114", 50)
	if oldR > 0 && (oldR-newR)*100/oldR >= int64(pct) {
		c.add("KB114", "scales %s from %d to %d replicas (-%d%%)", what, oldR, newR, (oldR-newR)*100/oldR)
	}
}

func (c *checker) rollout(before, after map[string]any, kind string) {
	if !changed(before, after, "spec", "template") {
		return
	}
	replicas, ok := kobj.Int(after, "spec", "replicas")
	n := ""
	if ok {
		n = fmt.Sprintf(" of %d pod(s)", replicas)
	}
	imgs := imageChanges(before, after)
	img := ""
	if len(imgs) > 0 {
		img = "; image " + strings.Join(imgs, "; ")
	}
	if kind == "Deployment" && kobj.Str(after, "spec", "strategy", "type") == "Recreate" {
		c.add("KB115", "the pod template changes and the strategy is Recreate: all%s stop before new ones start (downtime)%s", strings.Replace(n, " of", "", 1), img)
		return
	}
	c.add("KB116", "the pod template changes: rolling restart%s%s", n, img)
}

func (c *checker) service(before, after map[string]any) {
	var parts []string
	if changed(before, after, "spec", "selector") {
		parts = append(parts, fmt.Sprintf("selector %s → %s", selector(before), selector(after)))
	}
	parts = append(parts, servicePortChanges(before, after)...)
	if len(parts) == 0 {
		return
	}
	pods := ""
	if s := c.in.Service; s != nil && changed(before, after, "spec", "selector") {
		pods = fmt.Sprintf("; pods behind it: %d → %d", s.Before, s.After)
		if s.After == 0 && s.Before > 0 {
			pods += ", so traffic to it stops"
		}
	}
	c.add("KB113", "Service %s changes: %s%s", kobj.Name(after), strings.Join(parts, ", "), pods)
}

func selector(o map[string]any) string {
	m := kobj.StringMap(o, "spec", "selector")
	if len(m) == 0 {
		return "(none)"
	}
	var parts []string
	for k, v := range m {
		parts = append(parts, safeText(k+"="+v, 80))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// ---- security --------------------------------------------------------------

var powerfulRoles = map[string]bool{"cluster-admin": true, "admin": true}

func (c *checker) rbac() {
	r := c.in.Req
	if r.Group != "rbac.authorization.k8s.io" || r.Verb == "delete" || r.Verb == "deletecollection" {
		return
	}
	obj := c.in.Sim.After
	switch r.Resource {
	case "rolebindings", "clusterrolebindings":
		role := kobj.Str(obj, "roleRef", "name")
		if !powerfulRoles[role] {
			return
		}
		var subj []string
		for _, s := range kobj.Slice(obj, "subjects") {
			subj = append(subj, safeText(kobj.Str(s, "kind")+" "+kobj.Str(s, "name"), 80))
		}
		where := "the whole cluster"
		if r.Resource == "rolebindings" {
			where = "namespace " + kobj.Namespace(obj)
		}
		c.add("KB131", "grants %s %s in %s", orNone(strings.Join(subj, ", ")), role, where)
	case "roles", "clusterroles":
		var grants []string
		for _, rule := range kobj.Slice(obj, "rules") {
			verbs := stringsOf(kobj.Slice(rule, "verbs"))
			res := stringsOf(kobj.Slice(rule, "resources"))
			groups := stringsOf(kobj.Slice(rule, "apiGroups"))
			risky := contains(verbs, "*") || contains(res, "*") || contains(groups, "*") ||
				contains(verbs, "escalate") || contains(verbs, "bind") || contains(verbs, "impersonate")
			if risky {
				grants = append(grants, fmt.Sprintf("verbs %s on %s", strings.Join(verbs, ","), strings.Join(res, ",")))
			}
		}
		if len(grants) > 0 {
			c.add("KB131", "%s %s grants broad powers: %s", classify.Singular(r.Resource), kobj.Name(obj), safeText(strings.Join(grants, "; "), 200))
		}
	}
}

func (c *checker) secret() {
	r := c.in.Req
	if r.GroupResource() != "secrets" {
		return
	}
	sim := c.in.Sim
	switch r.Verb {
	case "delete":
		c.add("KB133", "deletes Secret %s (keys: %s)", r.Name, keys(sim.Before))
	case "deletecollection":
		c.add("KB133", "deletes %d Secret(s) in %s", len(kobj.Slice(sim.After, "items")), r.Namespace)
	case "create":
		c.add("KB133", "creates Secret %s (keys: %s); values are not shown", kobj.Name(sim.After), keys(sim.After))
	default:
		var changedKeys []string
		for _, ch := range Diff(sim.Before, sim.After) {
			if strings.HasPrefix(ch.Path, "data") {
				changedKeys = append(changedKeys, strings.TrimPrefix(strings.TrimPrefix(ch.Path, "data"), "."))
			}
		}
		if len(changedKeys) > 0 || sim.Before == nil {
			c.add("KB133", "changes Secret %s (keys changed: %s); values are not shown", kobj.Name(sim.After), orNone(safeText(strings.Join(changedKeys, ", "), 200)))
		}
	}
}

func keys(o map[string]any) string {
	var ks []string
	for k := range kobj.Map(o, "data") {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return orNone(safeText(strings.Join(ks, ", "), 200))
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func stringsOf(l []any) []string {
	var out []string
	for _, v := range l {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
