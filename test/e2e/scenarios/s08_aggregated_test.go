package scenarios

import (
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/policy"
)

// Scenario 8: metrics-server, a real aggregated API (test/e2e/metrics-server.yaml,
// installed by scenarios.sh). Reads pass; a write to it, even the agent's
// own dryRun=All, is asked as a real write with KB152, and kube-belay sends
// no dry run of its own to a server that may ignore dryRun.
func TestAggregatedAPIMetricsServer(t *testing.T) {
	e := need(t)
	e.needKind(t, "aggregated API server")
	e.admin(t, "", "wait", "apiservice/v1beta1.metrics.k8s.io", "--for=condition=Available", "--timeout=150s")

	var top run
	eventually(t, 120*time.Second, "kubectl top nodes through kube-belay", func() (bool, string) {
		top = e.agent("", "top", "nodes")
		return top.err == nil && strings.Contains(top.stdout, "CPU"), top.String()
	})
	if e.B.Q.Len() != 0 {
		t.Fatal("a metrics read was held")
	}
	saw(t, "kubectl top nodes through kube-belay, not asked:\n%s", top.stdout)

	body := `{"apiVersion":"metrics.k8s.io/v1beta1","kind":"PodMetrics","metadata":{"name":"forged","namespace":"default"},"timestamp":"2026-01-01T00:00:00Z","window":"10s","containers":[]}`
	path := "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods?dryRun=All"
	for _, act := range []policy.Action{policy.Deny, policy.Allow} {
		mark := e.B.Rec.mark()
		ch := e.agentAsync(body, "create", "--raw", path, "-f", "-")
		a := e.B.next(t)
		sentWhileHeld := e.B.Rec.since(mark, "/apis/metrics.k8s.io/")
		msg := hasFinding(t, a, "KB152", "aggregated")
		claim(t, "agent's dryRun=All POST to metrics.k8s.io: asked as %v, aggregated=%q, findings %s: %q", a.Req.Class, a.Req.Aggregated, findingIDs(a), msg)
		if a.Req.Aggregated == "" {
			t.Error("the request is not marked as served by an aggregated API")
		}
		for _, s := range sentWhileHeld {
			if s.Method != "GET" {
				t.Errorf("kube-belay sent %s %s to the aggregated API before the answer", s.Method, s.Path)
			}
		}
		e.B.answer(a, act, "")
		r := wait(t, ch)
		var posts []sent
		for _, s := range e.B.Rec.since(mark, "/apis/metrics.k8s.io/") {
			if s.Method == "POST" {
				posts = append(posts, s)
			}
		}
		switch act {
		case policy.Deny:
			if r.err == nil || len(posts) != 0 {
				t.Errorf("rejected: %s; POSTs upstream %+v", r, posts)
			}
			saw(t, "rejected: nothing was sent to metrics-server (0 POSTs)")
		default:
			if len(posts) != 1 {
				t.Errorf("approved: want exactly the agent's own POST upstream, have %+v", posts)
			}
			saw(t, "approved: exactly 1 POST went upstream (the agent's own), and metrics-server answered %d: %s", posts[0].Code, firstLine(r.stderr+r.stdout))
		}
	}
}
