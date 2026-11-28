package policy

// Round-3 review (28.11.2026) regression test, from the reviewer's probe
// against feat/r2-agent-experience d057a6e (it failed there).

import (
	"strings"
	"testing"
)

// R3-L: an `ask` rule that matches a credential (or impersonation) request
// turns the built-in deny into an ask, and the banner does not list it as
// weaker than the built-in defaults.
func TestR3AskRuleWeakensDenyDefault(t *testing.T) {
	p, err := Parse([]byte(`apiVersion: kube-belay.dev/v1alpha1
kind: Policy
rules:
  - name: dev-is-careful
    match: {namespaces: [dev]}
    action: ask
`), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := req("POST", "/api/v1/namespaces/dev/serviceaccounts/deployer/token")
	got := p.Decide(dev, r, Facts{}).Action
	through := strings.Join(p.LetsThrough(dev), "\n")
	t.Logf("token request in dev: %s; banner lines: %q", got, through)
	if got != Deny && through == "" {
		t.Errorf("a token request is %s, not denied, and the banner says nothing is weaker", got)
	}
}

// R3-L1: a rule that names the class lowers it, and the banner says so.
func TestR3AskRuleNamingTheClassIsListed(t *testing.T) {
	p, err := Parse([]byte(`rules:
  - name: tokens-ask
    match: {namespaces: [dev], classes: [credential]}
    action: ask
`), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := req("POST", "/api/v1/namespaces/dev/serviceaccounts/deployer/token")
	if got := p.Decide(dev, r, Facts{}).Action; got != Ask {
		t.Errorf("named: %s", got)
	}
	through := strings.Join(p.LetsThrough(dev), "\n")
	if !strings.Contains(through, `rule "tokens-ask", line 2 asks about credential requests instead of refusing them`) {
		t.Errorf("%q", through)
	}
	// A broad allow rule does not let token requests through either.
	p, _ = Parse([]byte("rules:\n  - {name: dev-free, match: {namespaces: [dev]}, action: allow}\n"), "belay.yaml")
	if got := p.Decide(dev, r, Facts{}).Action; got != Deny {
		t.Errorf("broad allow: %s", got)
	}
}
