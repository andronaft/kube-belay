package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
)

// BuiltInName is the --policy value that asks for the built-in defaults,
// whatever belay.yaml files exist.
const BuiltInName = "builtin"

// LetsThrough lists, for one context, what goes to the cluster without a
// person: the class defaults that allow and the rules that allow, in plain
// words. `serve` prints it at start, so a policy file found by accident
// (an example belay.yaml in the current folder) cannot pass writes
// unnoticed.
func (p *Policy) LetsThrough(t Target) []string {
	var out []string
	for _, c := range []classify.Class{classify.Write, classify.Connect, classify.SensitiveRead, classify.Unknown} {
		if p.Defaults.For(c) == Allow {
			out = append(out, fmt.Sprintf("every %s request no rule catches (defaults.%s: allow)", c, defaultKey(c)))
		}
	}
	for _, r := range p.Rules {
		if r.Action != Allow || !anyMatch(r.Match.Contexts, t.Context) || !anyMatch(r.Match.Clusters, t.Cluster) {
			continue
		}
		what := describeMatch(r.Match)
		if r.When != nil {
			what += " when " + describeWhen(r.When)
		}
		loc := ""
		if r.Line > 0 {
			loc = fmt.Sprintf(", line %d", r.Line)
		}
		out = append(out, fmt.Sprintf("%s (rule %q%s)", what, r.Name, loc))
	}
	return out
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
