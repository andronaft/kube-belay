package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/message"
	"github.com/andronaft/kube-belay/internal/policy"
)

// noop says why a write may pass without a person because it changes
// nothing ("" when it does not qualify): an update or patch of an existing
// object whose dry-run answer is the same stored object as the live one,
// compared exactly (consequence.SameStored: everything but the
// resourceVersion and the managedFields timestamps), with no finding at
// warn or above. The display diff is never used for this: it was written
// for people and folded list order, empty selectors and quantity-equal
// strings, which let real changes pass as no-ops (R2-C2 of the round-2
// review).
func noop(p *request) string {
	r := p.req
	if r.Class != classify.Write || (r.Verb != "update" && r.Verb != "patch") || r.Subresource != "" {
		return ""
	}
	sim := p.sim
	if sim == nil || sim.Err != nil || sim.Rejected != nil || sim.Before == nil || sim.After == nil || len(p.changes) > 0 {
		return ""
	}
	if consequence.MaxSeverity(p.findings).Rank() >= consequence.Warn.Rank() {
		return ""
	}
	if !consequence.SameStored(sim.Before, sim.After) {
		return ""
	}
	return "the dry run changes nothing"
}

// secretsTable lets a list or get of Secrets through without a person when
// the client asked for a table (kubectl get secrets does), and makes sure
// only a table of names arrives: the request may only be answered as a
// Table (the plain fallback is removed from Accept), and each row's object
// keeps its name, namespace, labels and age, not its annotations (a
// last-applied-configuration annotation can hold every value). Anything
// that is not such a table is refused. It reports whether it answered.
func (s *Server) secretsTable(w http.ResponseWriter, p *request) bool {
	r := p.req
	if r.Class != classify.SensitiveRead || r.GroupResource() != "secrets" || r.Method != http.MethodGet || r.Upgrade ||
		(r.Verb != "list" && r.Verb != "get") || r.Subresource != "" {
		return false
	}
	q := p.r.URL.Query()
	if io := q.Get("includeObject"); io == "Object" {
		return false
	}
	var tables []string
	for _, part := range strings.Split(p.r.Header.Get("Accept"), ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "as=Table") && strings.HasPrefix(part, "application/json") {
			tables = append(tables, part)
		}
	}
	if len(tables) == 0 {
		return false
	}
	// Each table is buffered (up to 64 MiB) to strip it: a few at a time.
	select {
	case s.tblSem <- struct{}{}:
		defer func() { <-s.tblSem }()
	case <-p.r.Context().Done():
		return true
	}
	out := p.r.Clone(p.r.Context())
	u := *s.Up.Server
	u.Path = strings.TrimSuffix(u.Path, "/") + p.r.URL.Path
	u.RawPath = ""
	u.RawQuery = p.r.URL.RawQuery
	out.URL, out.Host, out.RequestURI = &u, "", ""
	out.Header.Del("Authorization")
	out.Header.Set("Accept", strings.Join(tables, ","))
	out.Header.Del("Accept-Encoding")
	resp, err := s.Up.Transport.RoundTrip(out)
	if err != nil {
		s.printf("%s  kube-belay could not reach the API server: %s", s.clock(), consequence.SafeText(err.Error(), 300))
		writeStatus(w, http.StatusBadGateway, metav1.StatusReasonServiceUnavailable, message.Upstream(), nil)
		return true
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		writeStatus(w, http.StatusBadGateway, metav1.StatusReasonServiceUnavailable, message.Upstream(), nil)
		return true
	}
	v := audit.Verdict{Action: "allow", By: "kube-belay", Reason: "a table of Secret names, without values or annotations"}
	if resp.StatusCode/100 == 2 {
		clean, ok := namesOnly(body)
		if !ok {
			s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "asked for a table, got something else"}, message.NotATable(p.id, r))
			return true
		}
		body = clean
	}
	s.printf("%s  %-6s pass   %s %s %s: names only (a table without values or annotations)", s.clock(), short(r.Class), p.id, r.Verb, consequence.SafeText(r.Target(), 100))
	s.logRequest(p, &v, resp.StatusCode, "")
	for _, k := range []string{"Content-Type", "Warning", "Audit-Id"} {
		for _, val := range resp.Header.Values(k) {
			w.Header().Add(k, val)
		}
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
	return true
}

// namesOnly checks that body is a meta.k8s.io Table and strips each row's
// object down to name, namespace, labels, uid and creation time.
func namesOnly(body []byte) ([]byte, bool) {
	var t map[string]any
	if json.Unmarshal(body, &t) != nil || kobj.Kind(t) != "Table" || !strings.HasPrefix(kobj.Str(t, "apiVersion"), "meta.k8s.io/") {
		return nil, false
	}
	for _, row := range kobj.Slice(t, "rows") {
		rm, ok := row.(map[string]any)
		if !ok {
			return nil, false
		}
		o, ok := rm["object"].(map[string]any)
		if !ok {
			continue
		}
		if kobj.Kind(o) != "PartialObjectMetadata" && kobj.Kind(o) != "" {
			return nil, false // a full object (includeObject=Object)
		}
		md := kobj.Map(o, "metadata")
		keep := map[string]any{}
		for _, k := range []string{"name", "namespace", "labels", "uid", "creationTimestamp", "resourceVersion"} {
			if v, ok := md[k]; ok {
				keep[k] = v
			}
		}
		o["metadata"] = keep
	}
	b, err := json.Marshal(t)
	return b, err == nil
}

// ---- observe mode -------------------------------------------------------------

// Stats is what observe mode saw.
type Stats struct {
	mu       sync.Mutex
	Writes   int
	Ask      int
	Deny     int
	Refused  int
	Other    map[string]int // non-write requests that would be asked or denied, by class and action
	Findings map[string]int
	asked    map[string]*observed
	// hurt holds the first writes that carried a high or critical finding,
	// in the order they came, for the summary; hurtN counts all of them.
	hurt  []hurtWrite
	hurtN int
}

// maxHurt is how many writes with high or critical findings the summary lists.
const maxHurt = 10

type hurtWrite struct {
	id, action, target string
	findings           []consequence.Finding // high and critical only
}

type observed struct {
	ns, resource string
	verbs        map[string]bool
	n            int
}

func (s *Server) observed(w http.ResponseWriter, p *request) {
	req := p.req
	st := &s.Stats
	act := p.decision.Action
	st.mu.Lock()
	if st.Other == nil {
		st.Other, st.Findings, st.asked = map[string]int{}, map[string]int{}, map[string]*observed{}
	}
	would := string(act)
	if req.Class == classify.Write {
		st.Writes++
		switch {
		case p.sim != nil && p.sim.Rejected != nil && act != policy.Deny:
			st.Refused++
			would = "be refused by the API server"
		case act == policy.Ask:
			st.Ask++
			// Never suggested as allow (R2-L9 of the round-2 review): deletes,
			// Secrets, RBAC and cluster-scoped objects.
			if consequence.MaxSeverity(p.findings).Rank() < consequence.High.Rank() && req.Verb != "delete" && req.Verb != "deletecollection" &&
				req.GroupResource() != "secrets" && req.Group != "rbac.authorization.k8s.io" && req.Namespace != "" {
				k := req.Namespace + "\x00" + req.GroupResource()
				o := st.asked[k]
				if o == nil {
					o = &observed{ns: req.Namespace, resource: req.GroupResource(), verbs: map[string]bool{}}
					st.asked[k] = o
				}
				o.verbs[req.Verb] = true
				o.n++
			}
		case act == policy.Deny:
			st.Deny++
		}
		for _, f := range p.findings {
			st.Findings[f.ID]++
		}
		if consequence.MaxSeverity(p.findings).Rank() >= consequence.High.Rank() {
			st.hurtN++
			if len(st.hurt) < maxHurt {
				hw := hurtWrite{id: p.id, action: req.Action(), target: req.Target()}
				for _, f := range p.findings {
					if f.Severity.Rank() >= consequence.High.Rank() {
						hw.findings = append(hw.findings, f)
					}
				}
				sort.SliceStable(hw.findings, func(i, j int) bool { return hw.findings[i].Severity.Rank() > hw.findings[j].Severity.Rank() })
				st.hurt = append(st.hurt, hw)
			}
		}
	} else if act != policy.Allow {
		st.Other[string(req.Class)+" "+string(act)]++
	}
	st.mu.Unlock()
	if act == policy.Allow && req.Class != classify.Write {
		s.forward(w, p, audit.Verdict{Action: "allow", By: "policy"}, nil)
		return
	}
	label := map[policy.Action]string{policy.Allow: "would pass", policy.Ask: "would ASK", policy.Deny: "would DENY"}[act]
	if would == "be refused by the API server" {
		label = "would be REFUSED by the API server"
	}
	s.printf("%s  OBSERVE %s %s %s %s  (rule %s)", s.clock(), label, p.id, req.Action(), consequence.SafeText(req.Target(), 100), consequence.SafeText(p.decision.Rule, 60))
	for _, f := range p.findings {
		if f.Severity.Rank() >= consequence.Warn.Rank() {
			s.printf("            %s %s", f.ID, consequence.SafeText(f.Message, 200))
		}
	}
	s.forward(w, p, audit.Verdict{Action: "allow", By: "observe", Reason: "would " + would + " (observe mode: nothing is blocked)"},
		[]string{message.ObserveWarning(would, p.decision)})
}

// ObserveSummary is printed when an observe session ends: what would have
// happened, and a starting belay.yaml.
func (s *Server) ObserveSummary(context string) (summary, suggested string) {
	st := &s.Stats
	st.mu.Lock()
	defer st.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "Observe mode summary (nothing was blocked or held):\n")
	fmt.Fprintf(&b, "  writes: %d; would have asked you: %d; would have denied: %d; refused by the API server's dry run: %d\n", st.Writes, st.Ask, st.Deny, st.Refused)
	var other []string
	for k, n := range st.Other {
		other = append(other, fmt.Sprintf("%s %d", k, n))
	}
	sort.Strings(other)
	if len(other) > 0 {
		fmt.Fprintf(&b, "  other requests that would not have passed: %s\n", strings.Join(other, ", "))
	}
	type kv struct {
		k string
		n int
	}
	var fs []kv
	for k, n := range st.Findings {
		fs = append(fs, kv{k, n})
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].n > fs[j].n || fs[i].n == fs[j].n && fs[i].k < fs[j].k })
	if len(fs) > 0 {
		var top []string
		for i, f := range fs {
			if i == 8 {
				break
			}
			name := f.k
			if r, ok := consequence.Lookup(f.k); ok {
				name += " " + r.Name
			}
			top = append(top, fmt.Sprintf("%s ×%d", name, f.n))
		}
		fmt.Fprintf(&b, "  top findings: %s\n", strings.Join(top, ", "))
	}
	if st.hurtN > 0 {
		fmt.Fprintf(&b, "  writes with a high or critical finding, which went through because nothing was held: %d\n", st.hurtN)
		for _, h := range st.hurt {
			fmt.Fprintf(&b, "    %s %s %s\n", h.id, h.action, consequence.SafeText(h.target, 100))
			for i, f := range h.findings {
				if i == 2 {
					fmt.Fprintf(&b, "        and %d more\n", len(h.findings)-2)
					break
				}
				fmt.Fprintf(&b, "        %s %s %s\n", f.ID, f.Severity, consequence.SafeText(f.Message, 160))
			}
		}
		if st.hurtN > len(st.hurt) {
			fmt.Fprintf(&b, "    and %d more; every one is in the log (kube-belay log)\n", st.hurtN-len(st.hurt))
		}
	}
	var sb strings.Builder
	sb.WriteString("# A starting belay.yaml, suggested by `kube-belay serve --observe` from what it saw.\n")
	sb.WriteString("# Read it before you use it: each allow rule lets through writes that would have\n")
	sb.WriteString("# asked you and had no high or critical finding. The ask rules keep asking for\n")
	sb.WriteString("# high and critical findings everywhere (the strictest action wins).\n")
	sb.WriteString("# The agent's own writes shaped this file: an agent that wrote more than it\n")
	sb.WriteString("# needed gets allow rules for that too. Deletes, Secrets, RBAC and\n")
	sb.WriteString("# cluster-scoped objects are never suggested.\n")
	sb.WriteString("apiVersion: kube-belay.dev/v1alpha1\nkind: Policy\nrules:\n")
	sb.WriteString("  - name: critical-findings-ask\n    when: {severityAtLeast: critical}\n    action: ask\n")
	sb.WriteString("  - name: high-findings-ask\n    when: {severityAtLeast: high}\n    action: ask\n")
	sb.WriteString("  - name: big-deletes-ask\n    when: {deletes: {moreThan: 10}}\n    action: ask\n")
	var keys []string
	for k := range st.asked {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		o := st.asked[k]
		var verbs []string
		for v := range o.verbs {
			verbs = append(verbs, v)
		}
		sort.Strings(verbs)
		ns := fmt.Sprintf("%q", o.ns)
		fmt.Fprintf(&sb, "  - name: observed-%d   # %d write(s) seen\n    match: {contexts: [%q], namespaces: [%s], resources: [%q], verbs: [%s], classes: [write]}\n    action: allow\n",
			i+1, o.n, context, ns, o.resource, strings.Join(verbs, ", "))
	}
	return b.String(), sb.String()
}
