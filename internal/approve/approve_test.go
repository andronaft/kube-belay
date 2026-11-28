package approve

import (
	"context"
	"net/http/httptest"
	"regexp"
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
	g.AddOneShot(OneShot{AskID: "#1", Fingerprint: "fp", Reviewed: "5"})
	if _, ok := g.TakeOneShot("other"); ok {
		t.Fatal("wrong fingerprint matched")
	}
	o, ok := g.TakeOneShot("fp")
	if !ok || o.Reviewed != "5" {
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

// H5: "yes to similar" is never offered on a high or critical finding or a
// delete, and its key includes the finding ids.
func TestSimilarScope(t *testing.T) {
	a := ask("#5")
	a.Req = classify.Classify(httptest.NewRequest("PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", nil), []byte("{}"))
	a.Target = policy.Target{Context: "kind-dev"}
	if !SimilarAllowed(a) || !strings.Contains(strings.Join(KeyHelp(a, true), "\n"), "patch apps/deployments in shop") || !strings.Contains(Keys(a), "[a] yes to similar") {
		t.Fatalf("plain patch: %v %s %q", SimilarAllowed(a), Keys(a), KeyHelp(a, true))
	}
	a.Findings = []consequence.Finding{{ID: "KB114", Severity: consequence.High}}
	if SimilarAllowed(a) {
		t.Fatal("offered with a high finding")
	}
	info := []consequence.Finding{{ID: "KB116", Severity: consequence.Info}}
	if SimilarKey(a.Target, a.Req, nil) == SimilarKey(a.Target, a.Req, info) {
		t.Fatal("the finding set is not in the key")
	}
	del := ask("#6")
	del.Req = classify.Classify(httptest.NewRequest("DELETE", "/api/v1/namespaces/shop/pods/p", nil), nil)
	if SimilarAllowed(del) {
		t.Fatal("offered for a delete")
	}
}

// M6: a retry of a request that stopped waiting joins its ask.
func TestReattach(t *testing.T) {
	q := NewQueue()
	a := NewAsk("#1")
	a.Fingerprint = "fp"
	q.Submit(a)
	a.Reviewed = "rev"
	if _, ok := q.Reattach("fp", "rev"); ok {
		t.Fatal("joined an ask whose request still waits")
	}
	q.Detach(a)
	// R2-H2: a retry whose dry run shows something else does not join.
	if old, ok := q.Reattach("fp", "other"); ok || old != a {
		t.Fatalf("joined although the dry run differs: %v %v", ok, old)
	}
	b, ok := q.Reattach("fp", "rev")
	if !ok || b != a || a.Detached() {
		t.Fatal("not joined")
	}
	if q.Len() != 1 {
		t.Fatal("a second ask was queued")
	}
	go q.Answer(a, Verdict{Action: policy.Allow})
	if v := <-a.Result(); v.Action != policy.Allow {
		t.Fatal(v)
	}
}

// M4: [d] shows the whole body and the whole exec command; the short view
// says what it left out.
func TestDetailsAreNotCut(t *testing.T) {
	long := strings.Repeat("x", 300)
	body := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"script":"` + long + `; rm -rf /data"}}`
	a := ask("#7")
	a.Req = classify.Classify(httptest.NewRequest("POST", "/api/v1/namespaces/a/configmaps", strings.NewReader(body)), []byte(body))
	a.Req.ContentType = "application/json"
	unwrap := regexp.MustCompile(`\n\s*↪ `)
	if out := Render(a, true); !strings.Contains(unwrap.ReplaceAllString(out, ""), "rm -rf /data") {
		t.Fatalf("[d] cut the body:\n%s", out)
	}
	cmd := "/api/v1/namespaces/a/pods/p/exec?command=sh&command=-c&command=" + strings.Repeat("echo%20noise%3B", 30) + "rm%20-rf%20%2Fdata"
	e := ask("#8")
	e.Req = classify.Classify(httptest.NewRequest("POST", cmd, nil), nil)
	short := Render(e, false)
	if !strings.Contains(short, "[d] shows every argument") {
		t.Fatalf("short exec view does not say it was cut:\n%s", short)
	}
	if out := Render(e, true); !strings.Contains(unwrap.ReplaceAllString(out, ""), "rm -rf /data") || !strings.Contains(out, "[2]") {
		t.Fatalf("[d] cut the command:\n%s", out)
	}
	if !strings.Contains(Keys(e), "[d]") {
		t.Fatal("[d] not offered for exec")
	}
}
