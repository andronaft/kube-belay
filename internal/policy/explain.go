package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
)

// BuiltInName is the --policy value that asks for the built-in defaults,
// whatever belay.yaml files exist.
const BuiltInName = "builtin"

// QuietName is the --policy value for the built-in defaults with quiet
// mode: on a context the person names with --quiet-context, a write whose
// dry run is one of four recognised changes passes without a prompt
// (consequence.Quiet).
const QuietName = "quiet"

// LetsThrough lists, for one context, every setting that is weaker than
// the built-in defaults, in plain words: class defaults that ask or allow
// where the built-in asks or denies (impersonation and credentials
// included), switched-off consequence rules, raised thresholds, rules that
// allow, and a missing critical-findings rule where something is allowed.
// An empty Target lists the rules of every context. `serve` prints it at
// start, so a policy file the agent wrote (or an
// example found by accident) cannot weaken kube-belay unnoticed (R2-H3 of
// the round-2 review: impersonation, credential and disabled rules were
// not listed, and the banner said nothing passes without you).
func (p *Policy) LetsThrough(t Target) []string {
	var out []string
	builtin := Default()
	allows := false
	for _, c := range classify.Classes {
		have, want := p.Defaults.For(c), builtin.Defaults.For(c)
		if have.rank() >= want.rank() {
			continue
		}
		if have == Allow {
			allows = true
		}
		out = append(out, fmt.Sprintf("defaults.%s: %s (built-in: %s): %s", defaultKey(c), have, want, weakerDefault(c, have)))
	}
	for _, id := range p.Consequences.Disable {
		name := id
		if r, ok := consequence.Lookup(id); ok {
			name = fmt.Sprintf("%s %s (%s)", id, r.Name, r.Severity)
		}
		out = append(out, fmt.Sprintf("consequences.disable: rule %s is off: what it finds counts as no risk, also for [r] and a batch yes", name))
	}
	for id, v := range p.Consequences.Thresholds {
		if def := map[string]int{"KB106": 10, "KB114": 50}[id]; v > def {
			out = append(out, fmt.Sprintf("consequences.thresholds.%s: %d (built-in: %d)", id, v, def))
		}
	}
	for _, r := range p.Rules {
		every := t == Target{} // policy check: every context
		if !every && (!anyMatch(r.Match.Contexts, t.Context) || !anyMatch(r.Match.Clusters, t.Cluster)) {
			continue
		}
		if r.Action == Ask {
			// An ask rule that names a class the built-in refuses turns those
			// refusals into questions (R3-L1).
			for _, c := range []classify.Class{classify.Credential, classify.Impersonation} {
				if r.Match.namesClass(c) && p.Defaults.For(c) == Deny {
					out = append(out, fmt.Sprintf("rule %q%s asks about %s requests instead of refusing them: %s", r.Name, lineOf(r), c, weakerDefault(c, Ask)))
				}
			}
			continue
		}
		if r.Action != Allow {
			continue
		}
		allows = true
		what := describeMatch(r.Match)
		if r.When != nil {
			what += " when " + describeWhen(r.When)
		}
		out = append(out, fmt.Sprintf("rule %q%s allows %s", r.Name, lineOf(r), what))
	}
	if allows && !p.asksOnCritical() {
		out = append(out, "no rule asks on a critical finding (the built-in critical-findings-ask is not in this file): what a rule or default lets through passes even with one")
	}
	return out
}

func lineOf(r Rule) string {
	if r.Line > 0 {
		return fmt.Sprintf(", line %d", r.Line)
	}
	return ""
}

// asksOnCritical reports whether a rule asks or denies on every critical
// finding.
func (p *Policy) asksOnCritical() bool {
	for _, r := range p.Rules {
		if r.Action != Allow && r.When != nil && r.When.SeverityAtLeast != "" && consequence.Severity(r.When.SeverityAtLeast).Rank() <= consequence.Critical.Rank() &&
			len(r.When.Findings) == 0 && r.When.Deletes == nil && r.When.Pods == nil && r.Match.empty() {
			return true
		}
	}
	return false
}

func (m Match) empty() bool {
	return len(m.Contexts)+len(m.Clusters)+len(m.Namespaces)+len(m.Resources)+len(m.Verbs)+len(m.Classes)+len(m.Names)+len(m.UserAgents) == 0
}

func weakerDefault(c classify.Class, a Action) string {
	pass := "they pass without you"
	if a == Ask {
		pass = "they are asked instead of refused"
	}
	switch c {
	case classify.Write:
		return "writes no rule catches: " + pass
	case classify.SensitiveRead:
		return "Secret reads with their values: " + pass
	case classify.Connect:
		return "exec, attach, port-forward and proxy: " + pass
	case classify.Credential:
		return "minting tokens and approving certificates (a way out of kube-belay altogether): " + pass
	case classify.Impersonation:
		return "requests that act as another user or group (system:masters too), not dry-run: " + pass
	case classify.Unknown:
		return "requests kube-belay cannot read: " + pass
	}
	return pass
}

func defaultKey(c classify.Class) string {
	switch c {
	case classify.SensitiveRead:
		return "sensitiveRead"
	case classify.DryRun:
		return "dryRun"
	}
	return string(c)
}

func describeMatch(m Match) string {
	var parts []string
	classes := "requests"
	if len(m.Classes) > 0 {
		classes = strings.Join(m.Classes, "/") + " requests"
	}
	parts = append(parts, classes)
	add := func(label string, l []string) {
		if len(l) > 0 {
			parts = append(parts, label+" "+strings.Join(l, ", "))
		}
	}
	add("verbs", m.Verbs)
	add("on", m.Resources)
	add("in namespaces", m.Namespaces)
	add("named", m.Names)
	add("from", m.UserAgents)
	return strings.Join(parts, " ")
}

func describeWhen(w *When) string {
	var parts []string
	if w.SeverityAtLeast != "" {
		parts = append(parts, "a finding is at least "+w.SeverityAtLeast)
	}
	if len(w.Findings) > 0 {
		parts = append(parts, "a finding is "+strings.Join(w.Findings, " or "))
	}
	if w.Deletes != nil {
		parts = append(parts, fmt.Sprintf("more than %d objects are deleted", w.Deletes.MoreThan))
	}
	if w.Pods != nil {
		parts = append(parts, fmt.Sprintf("more than %d pods stop", w.Pods.MoreThan))
	}
	return strings.Join(parts, " and ")
}

// KnownResources are the built-in resource names (plural, as in a URL) that
// a rule may name without a group. Names with a group ("apps/deployments",
// "widgets.example.com/widgets") are not checked.
var KnownResources = []string{
	"bindings", "componentstatuses", "configmaps", "endpoints", "events", "limitranges", "namespaces", "nodes",
	"persistentvolumeclaims", "persistentvolumes", "pods", "podtemplates", "replicationcontrollers", "resourcequotas",
	"secrets", "serviceaccounts", "services",
	"pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "pods/log", "pods/eviction", "pods/binding",
	"pods/ephemeralcontainers", "pods/status", "services/proxy", "nodes/proxy", "serviceaccounts/token",
	"deployments", "replicasets", "statefulsets", "daemonsets", "controllerrevisions", "deployments/scale",
	"statefulsets/scale", "replicasets/scale", "jobs", "cronjobs", "horizontalpodautoscalers", "ingresses",
	"ingressclasses", "networkpolicies", "poddisruptionbudgets", "roles", "rolebindings", "clusterroles",
	"clusterrolebindings", "storageclasses", "volumeattachments", "csidrivers", "csinodes", "csistoragecapacities",
	"customresourcedefinitions", "apiservices", "mutatingwebhookconfigurations", "validatingwebhookconfigurations",
	"validatingadmissionpolicies", "validatingadmissionpolicybindings", "certificatesigningrequests", "leases",
	"priorityclasses", "runtimeclasses", "endpointslices", "flowschemas", "prioritylevelconfigurations",
	"tokenreviews", "subjectaccessreviews", "selfsubjectaccessreviews", "localsubjectaccessreviews",
	"selfsubjectrulesreviews", "selfsubjectreviews", "*",
}

var wellKnownNamespaces = []string{"default", "kube-system", "kube-public", "kube-node-lease"}

// read and write verbs, for the never-matches checks.
var readVerbs = []string{"get", "list", "watch"}
var writeVerbs = []string{"create", "update", "patch", "delete", "deletecollection"}
var connectVerbs = []string{"exec", "attach", "portforward", "proxy", "ephemeralcontainers"}

// matchWarnings finds rules that can never match, and probable typos.
func (r *Rule) matchWarnings() []string {
	var out []string
	at := fmt.Sprintf("rule %q (line %d)", r.Name, r.Line)
	for _, res := range r.Match.Resources {
		if strings.Contains(res, "*") || strings.Contains(res, ".") || strings.Count(res, "/") == 2 {
			continue
		}
		base := res
		if i := strings.Index(res, "/"); i >= 0 && !contains(KnownResources, res) {
			// group/resource of a built-in group, or resource/subresource
			if g := res[:i]; strings.Count(res, "/") == 1 && !contains(KnownResources, g) && !contains(KnownResources, g+"s") {
				base = res[i+1:]
			}
		}
		if !contains(KnownResources, base) && !contains(KnownResources, res) {
			msg := fmt.Sprintf("%s: resource %q is not a built-in resource name", at, res)
			if s := closest(base, KnownResources); s != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", s)
			}
			out = append(out, msg+"; custom resources are written group/resource, e.g. example.com/widgets")
		}
	}
	for _, ns := range r.Match.Namespaces {
		if s := closest(ns, wellKnownNamespaces); s != "" && s != ns {
			out = append(out, fmt.Sprintf("%s: namespace %q looks like a typo of %q", at, ns, s))
		}
	}
	if len(r.Match.Classes) > 0 && len(r.Match.Verbs) > 0 && !contains(r.Match.Classes, "*") && !anyWild(r.Match.Verbs) {
		possible := false
		for _, c := range r.Match.Classes {
			for _, v := range r.Match.Verbs {
				if classAllowsVerb(c, v) {
					possible = true
				}
			}
		}
		if !possible {
			out = append(out, fmt.Sprintf("%s: never matches: classes %s never have verbs %s", at, strings.Join(r.Match.Classes, ", "), strings.Join(r.Match.Verbs, ", ")))
		}
	}
	if contains(r.Match.Classes, "read") && len(r.Match.Classes) == 1 && len(r.Match.Resources) > 0 && allSecrets(r.Match.Resources) {
		out = append(out, fmt.Sprintf("%s: never matches: reads of Secrets are class sensitive-read, not read", at))
	}
	return out
}

func classAllowsVerb(class, verb string) bool {
	switch class {
	case "read", "sensitive-read":
		return contains(readVerbs, verb)
	case "write", "dry-run":
		return contains(writeVerbs, verb)
	case "connect":
		return contains(connectVerbs, verb)
	case "review", "credential":
		return verb == "create" || verb == "update" || verb == "patch"
	case "discovery":
		return verb == "get"
	}
	return true // impersonation, unknown: any verb
}

func allSecrets(rs []string) bool {
	for _, r := range rs {
		if r != "secrets" {
			return false
		}
	}
	return true
}

func anyWild(l []string) bool {
	for _, s := range l {
		if strings.Contains(s, "*") {
			return true
		}
	}
	return false
}

// closest returns the candidate within edit distance 2 of s ("" if none).
func closest(s string, candidates []string) string {
	best, bestD := "", 3
	for _, c := range candidates {
		if d := distance(s, c); d < bestD {
			best, bestD = c, d
		}
	}
	return best
}

func distance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

var unknownField = regexp.MustCompile(`field (\S+) not found in type policy\.(\w+)`)

// fieldNames are the keys of each part of the file, for "did you mean".
var fieldNames = map[string][]string{
	"Policy":       {"apiVersion", "kind", "defaults", "holdTimeout", "blastBudget", "consequences", "rules"},
	"Defaults":     {"discovery", "read", "sensitiveRead", "review", "dryRun", "write", "connect", "credential", "impersonation", "unknown"},
	"Consequences": {"disable", "thresholds"},
	"Rule":         {"name", "match", "when", "action", "message"},
	"Match":        {"contexts", "clusters", "namespaces", "resources", "verbs", "classes", "names", "userAgents"},
	"When":         {"severityAtLeast", "findings", "deletes", "pods"},
	"Count":        {"moreThan"},
}

// friendlyYAMLError rewrites the decoder's "field x not found in type
// policy.Match" into "unknown key `x` in match (did you mean `y`?)".
func friendlyYAMLError(msg string) string {
	return unknownField.ReplaceAllStringFunc(msg, func(m string) string {
		sub := unknownField.FindStringSubmatch(m)
		key, typ := sub[1], sub[2]
		where := strings.ToLower(typ[:1]) + typ[1:]
		s := fmt.Sprintf("unknown key `%s` in %s", key, where)
		if c := closest(key, fieldNames[typ]); c != "" {
			s += fmt.Sprintf(" (did you mean `%s`?)", c)
		} else if names := fieldNames[typ]; len(names) > 0 {
			sorted := append([]string(nil), names...)
			sort.Strings(sorted)
			s += " (known: " + strings.Join(sorted, ", ") + ")"
		}
		return s
	})
}
