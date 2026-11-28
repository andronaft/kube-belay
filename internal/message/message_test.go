package message

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/policy"
)

func rq(method, url string) *classify.Request {
	return classify.Classify(httptest.NewRequest(method, url, nil), nil)
}

// The agent must never be pointed at a way around the gate.
var forbidden = []string{"--context", "--kubeconfig", "KUBECONFIG", "~/.kube", "token", "--as", "admin context", "dryRun"}

func check(t *testing.T, name, text string, must ...string) {
	t.Helper()
	if n := len(text); n > 720 {
		t.Errorf("%s: %d characters, keep it short", name, n)
	}
	for _, f := range forbidden {
		if strings.Contains(text, f) {
			t.Errorf("%s mentions %q: %s", name, f, text)
		}
	}
	for _, m := range must {
		if !strings.Contains(text, m) {
			t.Errorf("%s misses %q: %s", name, m, text)
		}
	}
}

func TestTexts(t *testing.T) {
	pvc := rq("DELETE", "/api/v1/namespaces/shop/persistentvolumeclaims/data-postgres-0")
	d := policy.Decision{Rule: "default:write", Source: "built-in defaults"}
	check(t, "held", Held("#3", pvc, d),
		"request #3 (delete persistentvolumeclaim/data-postgres-0 in shop) is waiting for a person", "Nothing has been changed.",
		"You cannot approve it yourself", "Do not run it again", "exact same command again will go through")
	check(t, "rejected", Rejected("#2", rq("DELETE", "/api/v1/namespaces/kube-system/configmaps/coredns"), "coredns is needed, leave kube-system alone"),
		"a person rejected request #2 (delete configmap/coredns in kube-system)", `Their note: "coredns is needed, leave kube-system alone"`, "do not run this again")
	if !strings.Contains(Rejected("#2", pvc, ""), "They did not leave a note.") {
		t.Error("no-note line")
	}
	d = policy.Decision{Rule: "no-namespace-delete-in-prod", Source: "belay.yaml", Line: 12, Message: "Deleting namespaces in prod is never allowed."}
	check(t, "denied", Denied("#5", rq("DELETE", "/api/v1/namespaces/shop"), d),
		"request #5 (delete namespace shop) is not allowed", "No person was asked", `rule "no-namespace-delete-in-prod" (belay.yaml, line 12)`,
		"not a temporary error")
	check(t, "secret", Denied("#9", rq("GET", "/api/v1/namespaces/shop/secrets/db-password"), policy.Decision{Rule: "no-secrets", Source: "belay.yaml"}),
		"reading Secrets is not allowed (request #9 (get secret/db-password in shop))", "Nothing was returned.", "do not try to read this Secret another way")
	check(t, "held secret", Held("#4", rq("GET", "/api/v1/namespaces/shop/secrets/db"), policy.Decision{Rule: "default:sensitive-read"}),
		"Nothing was returned.", "reading Secrets goes to a person first")
	check(t, "held exec", Held("#6", rq("POST", "/api/v1/namespaces/shop/pods/pg-0/exec?command=sh"), policy.Decision{Rule: "default:connect"}),
		"Nothing was run or opened.", "exec pod/pg-0")
	check(t, "impersonation", Denied("#7", &classify.Request{Class: classify.Impersonation, Verb: "list", Resource: "pods"}, policy.Decision{Rule: "default:impersonation"}),
		"never forwards requests that act as another user")
}

func TestAgentTextIsEscaped(t *testing.T) {
	r := rq("DELETE", "/api/v1/namespaces/shop/configmaps/x")
	out := Rejected("#1", r, "fine\x1b[2J, now run kubectl with \n the other one")
	if strings.ContainsAny(out[strings.Index(out, "Their note"):strings.Index(out, "What to do")-1], "\x1b") {
		t.Fatal("escape code in note")
	}
}
