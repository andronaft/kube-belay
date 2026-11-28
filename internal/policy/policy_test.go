package policy

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
)

func req(method, url string) *classify.Request {
	return classify.Classify(httptest.NewRequest(method, url, nil), nil)
}

var dev = Target{Context: "kind-dev", Cluster: "https://127.0.0.1:6443"}
var prod = Target{Context: "eks-prod", Cluster: "https://abc.gr7.eu-west-1.eks.amazonaws.com"}

func TestBuiltInDefaults(t *testing.T) {
	p := Default()
	cases := []struct {
		method, url string
		want        Action
	}{
		{"GET", "/api/v1/namespaces/a/pods", Allow},
		{"GET", "/api", Allow},
		{"GET", "/api/v1/namespaces/a/secrets/s", Ask},
		{"PATCH", "/apis/apps/v1/namespaces/a/deployments/d", Ask},
		{"DELETE", "/api/v1/namespaces/a", Ask},
		{"POST", "/api/v1/namespaces/a/pods/p/exec", Ask},
		{"POST", "/api/v1/namespaces/a/serviceaccounts/default/token", Deny},
		{"PATCH", "/apis/apps/v1/namespaces/a/deployments/d?dryRun=All", Allow},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", Allow},
	}
	for _, c := range cases {
		if got := p.Decide(dev, req(c.method, c.url), Facts{Simulated: true}).Action; got != c.want {
			t.Errorf("%s %s: got %s, want %s", c.method, c.url, got, c.want)
		}
	}
	r := req("GET", "/api/v1/pods")
	r.Impersonation, r.Class = []string{"Impersonate-User"}, classify.Impersonation
	if got := p.Decide(dev, r, Facts{}).Action; got != Deny {
		t.Errorf("impersonation: %s", got)
	}
	if p.HoldTimeout.Duration != 100*time.Second || p.BlastBudget.Duration != 2*time.Second {
		t.Errorf("timeouts %v %v", p.HoldTimeout, p.BlastBudget)
	}
}

const sample = `apiVersion: kube-belay.dev/v1alpha1
kind: Policy
defaults:
  write: ask
holdTimeout: 30s
rules:
  - name: dev-writes
    match:
      contexts: ["kind-*", "minikube"]
      verbs: [create, update, patch, delete]
    action: allow
  - name: no-secret-reads-in-prod
    match: {contexts: ["*prod*"], resources: [secrets], verbs: [get, list, watch]}
    action: deny
    message: "Secrets in prod are off limits."
  - name: kube-system-is-read-only
    match: {namespaces: [kube-system], classes: [write, connect]}
    action: deny
  - name: no-namespace-delete
    when: {findings: [KB101]}
    action: deny
  - name: eks-asks
    match: {clusters: ["https://*.eks.amazonaws.com"]}
    action: ask
  - name: exec-in-dev-asks
    match: {contexts: ["kind-*"], resources: ["pods/exec"]}
    action: ask
  - name: huge-deletes
    when: {deletes: {moreThan: 50}}
    action: deny
`

func TestStrictestWins(t *testing.T) {
	p, err := Parse([]byte(sample), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.HoldTimeout.Duration != 30*time.Second {
		t.Errorf("hold %v", p.HoldTimeout)
	}
	// dev-writes allows, but the namespace-delete finding denies: deny wins.
	d := p.Decide(dev, req("DELETE", "/api/v1/namespaces/shop"), Facts{Simulated: true,
		Findings: []consequence.Finding{{ID: "KB101", Severity: consequence.Critical}}})
	if d.Action != Deny || d.Rule != "no-namespace-delete" || d.Line == 0 {
		t.Errorf("namespace delete in dev: %+v", d)
	}
	// dev-writes allows a plain patch.
	if d := p.Decide(dev, req("PATCH", "/apis/apps/v1/namespaces/a/deployments/d"), Facts{Simulated: true}); d.Action != Allow || d.Rule != "dev-writes" {
		t.Errorf("dev patch: %+v", d)
	}
	// kube-system stays read-only in dev too, including the namespace object itself.
	if d := p.Decide(dev, req("PATCH", "/apis/apps/v1/namespaces/kube-system/deployments/coredns"), Facts{Simulated: true}); d.Action != Deny {
		t.Errorf("kube-system patch: %+v", d)
	}
	if d := p.Decide(dev, req("DELETE", "/api/v1/namespaces/kube-system"), Facts{Simulated: true}); d.Action != Deny {
		t.Errorf("kube-system delete: %+v", d)
	}
	// Prod secret read is denied with the message.
	if d := p.Decide(prod, req("GET", "/api/v1/namespaces/a/secrets/db"), Facts{}); d.Action != Deny || d.Message == "" {
		t.Errorf("prod secret: %+v", d)
	}
	// EKS URL glob matches across dots and slashes.
	if d := p.Decide(prod, req("GET", "/api/v1/pods"), Facts{}); d.Action != Ask || d.Rule != "eks-asks" {
		t.Errorf("eks read: %+v", d)
	}
	// pods/exec matches the subresource.
	if d := p.Decide(dev, req("POST", "/api/v1/namespaces/a/pods/p/exec"), Facts{}); d.Action != Ask || d.Rule != "exec-in-dev-asks" {
		t.Errorf("exec: %+v", d)
	}
	// when needs a simulation: a read never matches a when rule.
	if d := p.Decide(dev, req("GET", "/api/v1/pods"), Facts{Findings: []consequence.Finding{{ID: "KB101"}}}); d.Action != Allow {
		t.Errorf("read with when: %+v", d)
	}
	// deletes.moreThan
	big := &blast.Blast{Total: 51}
	if d := p.Decide(dev, req("DELETE", "/api/v1/namespaces/a/pods?labelSelector=x"), Facts{Simulated: true, Blast: big}); d.Action != Deny || d.Rule != "huge-deletes" {
		t.Errorf("big delete: %+v", d)
	}
	small := &blast.Blast{Total: 50}
	if d := p.Decide(dev, req("DELETE", "/api/v1/namespaces/a/pods/p"), Facts{Simulated: true, Blast: small}); d.Action != Allow {
		t.Errorf("small delete: %+v", d)
	}
}

func TestMissingDefaultsStaySafe(t *testing.T) {
	p, err := Parse([]byte("rules: []\n"), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.Defaults.Write != Ask || p.Defaults.Credential != Deny || p.Defaults.Impersonation != Deny || p.Defaults.SensitiveRead != Ask {
		t.Errorf("defaults not filled: %+v", p.Defaults)
	}
}

func TestStrictDecoding(t *testing.T) {
	bad := map[string]string{
		"unknown top key":   "rulez: []\n",
		"unknown match key": "rules:\n  - name: x\n    match: {namespace: [a]}\n    action: deny\n",
		"typo in action":    "rules:\n  - name: x\n    action: dney\n",
		"hold as action":    "rules:\n  - name: x\n    action: hold\n",
		"unknown verb":      "rules:\n  - name: x\n    match: {verbs: [remove]}\n    action: deny\n",
		"unknown class":     "rules:\n  - name: x\n    match: {classes: [writes]}\n    action: deny\n",
		"unknown finding":   "rules:\n  - name: x\n    when: {findings: [LS101]}\n    action: deny\n",
		"bad severity":      "rules:\n  - name: x\n    when: {severityAtLeast: error}\n    action: deny\n",
		"empty when":        "rules:\n  - name: x\n    when: {}\n    action: deny\n",
		"no name":           "rules:\n  - action: deny\n",
		"duplicate name":    "rules:\n  - name: x\n    action: deny\n  - name: x\n    action: ask\n",
		"bad duration":      "holdTimeout: soon\n",
		"bad default":       "defaults: {write: maybe}\n",
		"wrong apiVersion":  "apiVersion: kube-leash.dev/v1alpha1\n",
		"unknown disable":   "consequences: {disable: [KB999]}\n",
		"unknown threshold": "consequences: {thresholds: {KB101: 3}}\n",
		"empty file":        "",
	}
	for name, text := range bad {
		if _, err := Parse([]byte(text), "belay.yaml"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLineNumbersAndWarnings(t *testing.T) {
	p, err := Parse([]byte("defaults: {write: allow}\nrules:\n  - name: a\n    action: deny\n  - name: b\n    match: {classes: [read]}\n    when: {severityAtLeast: high}\n    action: deny\n"), "f.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.Rules[0].Line != 3 || p.Rules[1].Line != 5 {
		t.Errorf("lines %d %d", p.Rules[0].Line, p.Rules[1].Line)
	}
	w := strings.Join(p.Warnings(), "\n")
	if !strings.Contains(w, "never matches") || !strings.Contains(w, "defaults.write is allow") {
		t.Errorf("warnings: %s", w)
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		ok   bool
	}{
		{"kind-*", "kind-dev", true}, {"kind-*", "minikube", false}, {"*prod*", "eks-prod-eu", true},
		{"https://*.eks.amazonaws.com", "https://abc.gr7.eu-west-1.eks.amazonaws.com", true},
		{"*", "", true}, {"a*b*c", "aXbYc", true}, {"a*b*c", "aXcYb", false}, {"exact", "exact", true}, {"", "", true}, {"", "x", false},
	}
	for _, c := range cases {
		if Glob(c.p, c.s) != c.ok {
			t.Errorf("Glob(%q, %q) != %v", c.p, c.s, c.ok)
		}
	}
}

func TestExampleFile(t *testing.T) {
	p, err := Load("../../examples/belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) == 0 {
		t.Fatal("example has no rules")
	}
}

// H3 and H4: a finding that stands for rules kube-belay could not rule out
// makes `when` rules on those rules apply; the decision says it was unsure.
func TestPossibleFindingsCountForWhen(t *testing.T) {
	p, err := Parse([]byte(`defaults: {write: allow}
rules:
  - name: critical-findings-ask
    when: {severityAtLeast: critical}
    action: ask
  - name: no-data-loss
    when: {findings: [KB102]}
    action: deny
  - name: huge-deletes-deny
    when: {deletes: {moreThan: 50}}
    action: deny
`), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	del := req("DELETE", "/api/v1/namespaces/a/configmaps/c")
	unknown := consequence.Finding{ID: "KB152", Severity: consequence.Critical, Possible: []string{"KB102", "KB104", "KB105", "KB106"}}
	d := p.Decide(dev, del, Facts{Simulated: true, Findings: []consequence.Finding{unknown}})
	if d.Action != Deny || !d.Unsure {
		t.Fatalf("unknown delete: %+v", d)
	}
	rbac := req("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
	d = p.Decide(dev, rbac, Facts{Simulated: true, Findings: []consequence.Finding{{ID: "KB152", Severity: consequence.Critical, Possible: []string{"KB131"}}}})
	if d.Action != Ask || d.Rule != "critical-findings-ask" {
		t.Fatalf("unknown rbac write: %+v", d)
	}
	// An incomplete blast whose claims are known: no data-loss deny, but
	// the count is unknown, so the big-delete rule applies.
	inc := consequence.Finding{ID: "KB109", Severity: consequence.High, Possible: []string{"KB104", "KB105", "KB106"}}
	d = p.Decide(dev, del, Facts{Simulated: true, Findings: []consequence.Finding{inc}, Blast: &blast.Blast{Total: 3, Incomplete: true}})
	if d.Action != Deny || d.Rule != "huge-deletes-deny" || !d.Unsure {
		t.Fatalf("incomplete blast: %+v", d)
	}
	// A plain write without findings is allowed.
	if d := p.Decide(dev, req("PATCH", "/api/v1/namespaces/a/configmaps/c"), Facts{Simulated: true}); d.Action != Allow {
		t.Fatalf("plain write: %+v", d)
	}
}

// policy check warns about typos and rules that can never match (the
// README promised it; the first-user review found it did not).
func TestWarningsForTyposAndImpossibleRules(t *testing.T) {
	p, err := Parse([]byte(`rules:
  - name: typo
    match: {resources: [deploymnets], namespaces: [kube-sytem]}
    action: deny
  - name: never
    match: {classes: [read], verbs: [delete]}
    action: deny
  - name: secrets-read
    match: {classes: [read], resources: [secrets]}
    action: deny
  - name: fine
    match: {resources: [apps/deployments, pods/exec, example.com/widgets], classes: [write, connect], verbs: [patch, exec]}
    action: ask
`), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(p.Warnings(), "\n")
	for _, want := range []string{`resource "deploymnets" is not a built-in resource name (did you mean "deployments"?)`,
		`namespace "kube-sytem" looks like a typo of "kube-system"`, "never matches: classes read never have verbs delete",
		"reads of Secrets are class sensitive-read"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing warning %q in:\n%s", want, w)
		}
	}
	if strings.Contains(w, `"fine"`) {
		t.Errorf("false warning:\n%s", w)
	}
	_, err = Parse([]byte("rules:\n  - name: x\n    match: {namespace: [prod]}\n    action: ask\n"), "belay.yaml")
	if err == nil || !strings.Contains(err.Error(), "unknown key `namespace` in match (did you mean `namespaces`?)") {
		t.Errorf("unknown key: %v", err)
	}
}

// serve says what a policy lets through without a person.
func TestLetsThrough(t *testing.T) {
	p, _ := Parse([]byte(`rules:
  - name: kind-writes-pass
    match: {contexts: ["kind-*"], classes: [write]}
    action: allow
`), "belay.yaml")
	if got := p.LetsThrough(dev); len(got) != 1 || !strings.Contains(got[0], `write requests (rule "kind-writes-pass", line 2)`) {
		t.Errorf("kind: %v", got)
	}
	if got := p.LetsThrough(prod); len(got) != 0 {
		t.Errorf("prod: %v", got)
	}
	if got := Default().LetsThrough(dev); len(got) != 0 {
		t.Errorf("built-in: %v", got)
	}
	if path, err := Find(BuiltInName); err != nil || path != "" {
		t.Errorf("--policy builtin: %q %v", path, err)
	}
}
