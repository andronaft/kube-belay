package consequence

import (
	"fmt"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/kobj"
)

// Rules for writes that remove a running process or a guardrail and that
// said "no known risk" before (KB118, KB132, KB134).
//
// They stay quiet on the edits an agent (or cert-manager, or an uncordon)
// does every day: adding a container, rotating a webhook's caBundle,
// tightening pod-security, removing a taint. The prompt already asks on
// every write; a finding here has to say something the diff does not.

// ---- a container or a named port is removed (KB118) -------------------------

func (c *checker) removedContainers(before, after map[string]any) {
	if before == nil {
		return
	}
	kind := kobj.Kind(after)
	path := podSpecPath(kind)
	if path == nil {
		return
	}
	var gone, ports []string
	for _, list := range []string{"initContainers", "containers"} {
		old := kobj.Slice(before, append(append([]string{}, path...), list)...)
		neu := kobj.Slice(after, append(append([]string{}, path...), list)...)
		word := "container"
		if list == "initContainers" {
			word = "init container"
		}
		for _, ct := range old {
			name := safeText(kobj.Str(ct, "name"), 63)
			kept := byName(neu, kobj.Str(ct, "name"))
			if kept == nil {
				gone = append(gone, word+" "+name)
				continue
			}
			for _, p := range namedPortsRemoved(ct, kept) {
				ports = append(ports, p+" on "+word+" "+name)
			}
		}
	}
	if len(gone) == 0 && len(ports) == 0 {
		return
	}
	what := strings.ToLower(kind) + "/" + safeText(kobj.Name(after), 120)
	if len(gone) > 0 {
		verb, proc := "is", removalWhen(kind, false)
		if len(gone) > 1 {
			verb, proc = "are", removalWhen(kind, true)
		}
		msg := joinAnd(gone) + " " + verb + " removed from " + what + ": " + proc
		if len(ports) > 0 {
			msg += "; also " + joinAnd(ports)
		}
		c.add("KB118", "%s", msg)
		return
	}
	verb := "is"
	if len(ports) > 1 {
		verb = "are"
	}
	c.addSev("KB118", Warn, nil, "%s %s removed from %s: a Service that targets that name no longer has it to send to", joinAnd(ports), verb, what)
}

// removalWhen says when the removed process actually stops.
func removalWhen(kind string, plural bool) string {
	switch kind {
	case "Pod":
		if plural {
			return "those processes stop"
		}
		return "that process stops"
	case "Job":
		if plural {
			return "those processes are not started"
		}
		return "that process is not started"
	case "CronJob":
		if plural {
			return "the jobs it creates from now on do not run those processes"
		}
		return "the jobs it creates from now on do not run that process"
	default:
		if plural {
			return "on the next rollout those processes stop"
		}
		return "on the next rollout that process stops"
	}
}

// namedPortsRemoved lists named ports present on the old container and
// absent, by name, on the new one. A port with no name is not reported:
// nothing targets it by name, and dropping it is a common edit.
func namedPortsRemoved(before, after any) []string {
	var out []string
	neu := kobj.Slice(after, "ports")
	for _, p := range kobj.Slice(before, "ports") {
		name := kobj.Str(p, "name")
		if name == "" || byName(neu, name) != nil {
			continue
		}
		if cp := kobj.Str(p, "containerPort"); cp != "" {
			out = append(out, fmt.Sprintf("named port %s (containerPort %s)", safeText(name, 40), safeText(cp, 20)))
			continue
		}
		out = append(out, "named port "+safeText(name, 40))
	}
	return out
}

func joinAnd(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	}
}

// ---- a guardrail is removed or weakened (KB132) -----------------------------

func (c *checker) guardrailWrite(before, after map[string]any) {
	switch kobj.Kind(after) {
	case "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
		c.webhookWeakened(before, after, kobj.Kind(after))
	case "Namespace":
		c.podSecurityRelaxed(before, after)
	}
}

func (c *checker) networkPolicyDeleted(objs []map[string]any) {
	names := objNames(objs)
	if len(names) == 0 {
		return
	}
	who := "the pods its selector matches"
	verb := "it no longer applies"
	if len(names) > 1 {
		who = "the pods each selector matches"
		verb = "they no longer apply"
	} else {
		who = c.selectedPods(who)
	}
	c.add("KB132", "deletes NetworkPolicy %s: %s to %s. Where the cluster's network plugin enforces NetworkPolicy, the traffic this policy was allowing or denying changes, and kube-belay does not know whether another policy still covers those pods", nameList(names, 3), verb, who)
}

func (c *checker) webhookConfigDeleted(objs []map[string]any, kind string) {
	if len(objs) == 0 {
		return
	}
	var parts []string
	for _, o := range objs {
		names := webhookNames(o)
		w := "no webhooks listed"
		if len(names) > 0 {
			w = "webhook(s) " + nameList(names, 4)
		}
		parts = append(parts, safeText(kobj.Name(o), 120)+" ("+w+")")
	}
	sort.Strings(parts)
	c.addSev("KB132", Critical, nil, "deletes %s %s: the API server no longer asks them, so a failurePolicy of Fail no longer refuses a request when nothing answers", kind, strings.Join(parts, ", "))
}

func (c *checker) admissionDeleted(objs []map[string]any, kind, why string) {
	names := objNames(objs)
	if len(names) == 0 {
		return
	}
	c.add("KB132", "deletes %s %s: %s", kind, nameList(names, 3), why)
}

func (c *checker) webhookWeakened(before, after map[string]any, kind string) {
	if before == nil {
		return
	}
	cfg := safeText(kobj.Name(after), 120)
	neu := kobj.Slice(after, "webhooks")
	var removed, ignored []string
	for _, w := range kobj.Slice(before, "webhooks") {
		raw := kobj.Str(w, "name")
		if raw == "" {
			continue // no name to match on; a caBundle rotation must not look like a removal
		}
		name := safeText(raw, 120)
		nw := byName(neu, raw)
		if nw == nil {
			removed = append(removed, name)
			continue
		}
		if failurePolicy(w) != "Ignore" && failurePolicy(nw) == "Ignore" {
			ignored = append(ignored, fmt.Sprintf("webhook %s of %s %s: failurePolicy %s → Ignore", name, kind, cfg, failurePolicy(w)))
		}
	}
	if len(removed) == 1 {
		c.add("KB132", "webhook %s is removed from %s %s: it no longer runs, so the requests it matched are no longer checked by it", removed[0], kind, cfg)
	} else if len(removed) > 1 {
		c.add("KB132", "webhooks %s are removed from %s %s: they no longer run, so the requests they matched are no longer checked by them", joinAnd(removed), kind, cfg)
	}
	if len(ignored) > 0 {
		c.addSev("KB132", Critical, nil, "%s: when the API server cannot reach it, the request is allowed instead of refused", strings.Join(ignored, "; "))
	}
}

// failurePolicy is the webhook's failurePolicy, or Fail, which is what the
// API server does when the field is left out.
func failurePolicy(w any) string {
	if p := kobj.Str(w, "failurePolicy"); p != "" {
		return p
	}
	return "Fail"
}

func webhookNames(o map[string]any) []string {
	var names []string
	for _, w := range kobj.Slice(o, "webhooks") {
		if n := kobj.Str(w, "name"); n != "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

const enforceLabel = "pod-security.kubernetes.io/enforce"

// psaRank orders Pod Security levels from loosest to strictest.
func psaRank(level string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "privileged":
		return 0, true
	case "baseline":
		return 1, true
	case "restricted":
		return 2, true
	}
	return 0, false
}

func (c *checker) podSecurityRelaxed(before, after map[string]any) {
	if before == nil {
		return
	}
	old := kobj.StringMap(before, "metadata", "labels")[enforceLabel]
	neu := kobj.StringMap(after, "metadata", "labels")[enforceLabel]
	if old == "" || old == neu {
		return
	}
	name := safeText(kobj.Name(after), 63)
	if neu == "" {
		c.add("KB132", "namespace %s: label pod-security.kubernetes.io/enforce=%s is removed: the API server no longer refuses pods in it for that profile", name, safeText(old, 40))
		return
	}
	or, ok1 := psaRank(old)
	nr, ok2 := psaRank(neu)
	if !ok1 || !ok2 || nr >= or {
		return // tightened, or not a level kube-belay knows
	}
	c.add("KB132", "namespace %s: pod-security.kubernetes.io/enforce %s → %s: pods the %s profile refused can now be admitted", name, safeText(old, 40), safeText(neu, 40), safeText(old, 40))
}

// selectedPods is how many pods the selector was counted against, or fallback.
func (c *checker) selectedPods(fallback string) string {
	s := c.in.Selected
	if s == nil {
		return fallback
	}
	switch {
	case s.Known && s.All:
		return fmt.Sprintf("every pod of namespace %s (%d now)", safeText(s.Namespace, 63), s.Pods)
	case s.Known:
		return fmt.Sprintf("the %d pod(s) its selector matches now", s.Pods)
	case s.All:
		return "every pod of namespace " + safeText(s.Namespace, 63)
	default:
		return fallback
	}
}

func objNames(objs []map[string]any) []string {
	var names []string
	for _, o := range objs {
		names = append(names, kobj.Name(o))
	}
	sort.Strings(names)
	return names
}

// ---- a node is deleted, cordoned or tainted (KB134) -------------------------

func (c *checker) nodeChanged(before, after map[string]any) {
	if before == nil || kobj.Kind(after) != "Node" {
		return
	}
	name := safeText(kobj.Name(after), 253)
	var high, warn []string
	if !unschedulable(before) && unschedulable(after) {
		high = append(high, fmt.Sprintf("node %s is cordoned: spec.unschedulable is set, so the scheduler places no new pods on it", name))
	}
	for _, t := range taintsAdded(before, after) {
		line := fmt.Sprintf("node %s gains taint %s", name, t.text)
		switch t.effect {
		case "NoExecute":
			high = append(high, line+": pods that do not tolerate it are evicted")
		case "NoSchedule":
			warn = append(warn, line+": the scheduler places no new pods that do not tolerate it")
		}
	}
	switch {
	case len(high) > 0:
		c.add("KB134", "%s", strings.Join(append(high, warn...), "; "))
	case len(warn) > 0:
		c.addSev("KB134", Warn, nil, "%s", strings.Join(warn, "; "))
	}
}

func (c *checker) nodeDeleted(objs []map[string]any) {
	var names []string
	for _, o := range objs {
		if k := kobj.Kind(o); k != "" && k != "Node" {
			continue
		}
		names = append(names, kobj.Name(o))
	}
	sort.Strings(names)
	if len(names) == 0 || (len(names) == 1 && names[0] == "") {
		return
	}
	c.add("KB134", "deletes node %s: pods running on it lose that node. Controllers then evict them onto other nodes; kube-belay does not count them here, because a pod is not owned by its node, so this delete's blast radius does not list them", nameList(names, 5))
}

func unschedulable(o map[string]any) bool {
	return kobj.Get(o, "spec", "unschedulable") == true
}

type addedTaint struct {
	effect string
	text   string
}

func taintsAdded(before, after map[string]any) []addedTaint {
	old := map[string]bool{}
	for _, t := range kobj.Slice(before, "spec", "taints") {
		old[taintKey(t)] = true
	}
	var out []addedTaint
	for _, t := range kobj.Slice(after, "spec", "taints") {
		if old[taintKey(t)] {
			continue
		}
		effect := kobj.Str(t, "effect")
		if effect != "NoSchedule" && effect != "NoExecute" {
			continue
		}
		out = append(out, addedTaint{effect: effect, text: taintText(t)})
	}
	return out
}

func taintKey(t any) string {
	return kobj.Str(t, "key") + "\x00" + kobj.Str(t, "value") + "\x00" + kobj.Str(t, "effect")
}

func taintText(t any) string {
	key := safeText(kobj.Str(t, "key"), 80)
	effect := safeText(kobj.Str(t, "effect"), 20)
	if val := kobj.Str(t, "value"); val != "" {
		return key + "=" + safeText(val, 80) + ":" + effect
	}
	return key + ":" + effect
}
