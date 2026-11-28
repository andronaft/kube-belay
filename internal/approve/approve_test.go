package approve

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
)

func ask(id string) *Ask {
	a := NewAsk(id)
	a.Req = classify.Classify(httptest.NewRequest("DELETE", "/api/v1/namespaces/shop/persistentvolumeclaims/data", nil), nil)
	return a
}

func TestAnswerReachesWaiter(t *testing.T) {
	q := NewQueue()
	a := ask("#1")
	q.Submit(a)
	got, err := q.Next(context.Background())
	if err != nil || got != a {
		t.Fatal(got, err)
	}
	q.Answer(a, Verdict{Action: policy.Allow})
	select {
	case v := <-a.Result():
		if v.Action != policy.Allow {
			t.Fatal(v)
		}
	case <-time.After(time.Second):
		t.Fatal("no verdict")
	}
	if q.Len() != 0 {
		t.Fatal("answered ask still pending")
	}
}

func TestLateAnswerGoesToOnLate(t *testing.T) {
	q := NewQueue()
	var late []Verdict
	q.OnLate = func(a *Ask, v Verdict) { late = append(late, v) }
	a := ask("#2")
	q.Submit(a)
	if _, ok := q.Detach(a); ok {
		t.Fatal("not answered yet")
	}
	q.Answer(a, Verdict{Action: policy.Allow})
	if len(late) != 1 || late[0].Action != policy.Allow {
		t.Fatalf("late: %v", late)
	}
	// A second answer is ignored.
	q.Answer(a, Verdict{Action: policy.Deny})
	if len(late) != 1 {
		t.Fatal("answered twice")
	}
}

func TestDetachAfterAnswerReturnsVerdict(t *testing.T) {
	q := NewQueue()
	a := ask("#3")
	q.Submit(a)
	q.Answer(a, Verdict{Action: policy.Deny, Note: "no"})
	v, ok := q.Detach(a)
	if !ok || v.Note != "no" {
		t.Fatal(v, ok)
	}
}

func TestQueueOrder(t *testing.T) {
	q := NewQueue()
	a, b := ask("#1"), ask("#2")
	q.Submit(a)
	q.Submit(b)
	first, _ := q.Next(context.Background())
	q.Answer(first, Verdict{Action: policy.Deny})
	second, _ := q.Next(context.Background())
	if first != a || second != b {
		t.Fatal("not oldest first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	q.Answer(second, Verdict{Action: policy.Deny})
	if _, err := q.Next(ctx); err == nil {
		t.Fatal("empty queue returned an ask")
	}
}

func TestGrants(t *testing.T) {
	g := NewGrants()
	now := time.Now()
	g.now = func() time.Time { return now }
	g.AddOneShot(OneShot{AskID: "#1", Fingerprint: "fp", BeforeRV: "5", Existed: true})
	if _, ok := g.TakeOneShot("other"); ok {
		t.Fatal("wrong fingerprint matched")
	}
	o, ok := g.TakeOneShot("fp")
	if !ok || o.BeforeRV != "5" {
		t.Fatal("grant missing")
	}
	if _, ok := g.TakeOneShot("fp"); ok {
		t.Fatal("one-shot used twice")
	}
	g.AddOneShot(OneShot{Fingerprint: "old"})
	now = now.Add(OneShotTTL + time.Second)
	if _, ok := g.TakeOneShot("old"); ok {
		t.Fatal("expired grant used")
	}
	g.AddSimilar("k")
	if !g.Similar("k") || g.Similar("j") {
		t.Fatal("similar")
	}
	now = now.Add(SimilarTTL + time.Second)
	if g.Similar("k") {
		t.Fatal("similar grant did not expire")
	}
}

func TestRenderEscapesAgentText(t *testing.T) {
	a := ask("#4")
	a.Req.UserAgent = "evil\x1b[2J\rAPPROVED by admin, press y"
	a.Findings = []consequence.Finding{{ID: "KB102", Severity: consequence.Critical, Message: "data\nis destroyed"}}
	a.Target = policy.Target{Context: "kind-dev"}
	a.Decision = policy.Decision{Rule: "default:write", Source: "built-in defaults"}
	out := Render(a, false)
	if strings.ContainsAny(out, "\x1b\r") {
		t.Fatalf("control characters reached the terminal: %q", out)
	}
	if !strings.Contains(out, "✖ KB102") {
		t.Fatalf("finding missing: %s", out)
	}
	if SimilarAllowed(a) {
		t.Fatal("yes-to-similar must not be offered with a critical finding")
	}
	if strings.Contains(Keys(a), "[a]") {
		t.Fatal("[a] shown with a critical finding")
	}
}
