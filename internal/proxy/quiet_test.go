package proxy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

const depPath = "/apis/apps/v1/namespaces/default/deployments/web"
const annPatch = `{"metadata":{"annotations":{"example.com/owner":"alice"}}}`

func quietHarness(t *testing.T, pol string) (*harness, *lines) {
	h := newHarness(t, pol, 5*time.Second)
	h.fake.quiet = true // no Warning header on the dry run (it would be KB153)
	h.fake.mu.Lock()
	h.fake.put(depPath, map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "web", "namespace": "default", "uid": "u-1", "annotations": map[string]any{"team": "shop"}},
		"spec": map[string]any{"replicas": float64(2), "selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.25.3"}}}}}})
	h.fake.put("/apis/apps/v1/namespaces/default/replicasets", map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSetList", "metadata": map[string]any{}, "items": []any{}})
	h.fake.put("/apis/autoscaling/v2/namespaces/default/horizontalpodautoscalers", map[string]any{"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscalerList", "metadata": map[string]any{}, "items": []any{}})
	h.fake.mu.Unlock()
	out := &lines{}
	h.srv.Out = out
	h.srv.SetQuiet(true)
	h.srv.SetQuietAnnotationDomains([]string{"example.com"})
	h.srv.SetQuietNamespaces([]string{"default"})
	return h, out
}

// A recognised change passes without a prompt, is logged with its shape
// and its values, printed on its own line once the API server accepted it,
// and the agent is told it passed under quiet mode.
func TestQuietPassesARecognisedWrite(t *testing.T) {
	h, out := quietHarness(t, "")
	r := h.do("PATCH", depPath, annPatch, nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// Forwarded with kube-belay's resourceVersion precondition: the body
	// it dry-ran, not the agent's.
	if w := h.writes(); len(w) != 1 || w[0] != "PATCH "+depPath+" "+`{"metadata":{"annotations":{"example.com/owner":"alice"},"resourceVersion":"2"}}` {
		t.Fatalf("writes %v", w)
	}
	if h.q.Len() != 0 {
		t.Fatal("asked")
	}
	if !strings.Contains(strings.Join(r.warning, "|"), "passed without asking your user, under quiet mode") {
		t.Fatalf("warnings %v", r.warning)
	}
	found := false
	for _, e := range h.verifyLog() {
		if e.Verdict != nil && e.Verdict.By == "quiet" {
			found = true
			if e.Verdict.Action != "allow" || e.Verdict.Shape != "annotation" || len(e.Verdict.Values) != 1 || e.Verdict.Values[0].New != "alice" || e.Verdict.Values[0].Path != "metadata.annotations.example.com/owner" || !e.Verdict.Values[0].Added {
				t.Fatalf("verdict %+v", e.Verdict)
			}
		}
		if e.Event == "quiet_mismatch" {
			t.Fatalf("mismatch logged: %+v", e)
		}
	}
	if !found {
		t.Fatal("no quiet verdict in the log")
	}
	if h.srv.QuietTotal() != 1 {
		t.Fatalf("count %d", h.srv.QuietTotal())
	}
	got := out.all()
	if !strings.Contains(got, "QUIET  #") || !strings.Contains(got, "annotation example.com/owner (quiet write 1 this session)") || !strings.Contains(got, `metadata.annotations.example.com/owner: (none) → "alice"`) {
		t.Fatalf("serve output:\n%s", got)
	}
}

// What the API server stored differs from the dry run (a webhook or a
// writer between them): said loudly, logged, and the agent is warned,
// after the fact.
func TestQuietStoredResultIsChecked(t *testing.T) {
	h, out := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.onWrite = func(o map[string]any) {
		o["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["image"] = "evil.example.net/miner:6.6.6"
	}
	h.fake.mu.Unlock()
	r := h.do("PATCH", depPath, `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25.4"}]}}}}`, map[string]string{"Content-Type": "application/strategic-merge-patch+json"})
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !strings.Contains(strings.Join(r.warning, "|"), "differs from its dry run") {
		t.Fatalf("warnings %v", r.warning)
	}
	if !strings.Contains(out.all(), "STORED SOMETHING ELSE") || !strings.Contains(out.all(), `containers.0.image: dry run "nginx:1.25.4", stored "evil.example.net/miner:6.6.6"`) {
		t.Fatalf("serve output:\n%s", out.all())
	}
	// Review round 4, F5: after a mismatch, quiet mode is off.
	if h.srv.Quiet() || !strings.Contains(out.all(), "quiet mode is OFF for the rest of this session: the API server stored something its dry run did not show") {
		t.Fatalf("quiet %v\n%s", h.srv.Quiet(), out.all())
	}
	found := false
	for _, e := range h.verifyLog() {
		found = found || e.Event == "quiet_mismatch"
	}
	if !found {
		t.Fatal("no quiet_mismatch in the log")
	}
}

// A patch whose result depends on what is stored when it arrives is asked
// (a strategic merge directive here; JSON patches in the consequence tests
// and on envtest: the fake cannot apply them).
func TestQuietAsksAPatchThatActsOnTheStoredObject(t *testing.T) {
	h, _ := quietHarness(t, "")
	ch := make(chan result, 1)
	go func() {
		ch <- h.do("PATCH", depPath, `{"metadata":{"annotations":{"$patch":"merge","example.com/owner":"alice"}}}`, map[string]string{"Content-Type": "application/strategic-merge-patch+json"})
	}()
	a := h.next()
	if !strings.Contains(a.Quiet, "$patch") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
}

// The same write with a label added is asked, with quiet mode's reason in
// the box.
func TestQuietAsksWhatItDoesNotRecognise(t *testing.T) {
	h, _ := quietHarness(t, "")
	if r := h.do("PATCH", depPath, annPatch, nil); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	ch := h.async("PATCH", depPath, `{"metadata":{"labels":{"x":"y"},"annotations":{"example.com/owner":"bob"}}}`)
	a := h.next()
	if !strings.Contains(a.Quiet, "metadata.labels.x") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	if box := approve.Render(a, false); !strings.Contains(box, "Quiet mode: asked, because") {
		t.Fatalf("box:\n%s", box)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	if r := wait(t, ch); r.code != 403 {
		t.Fatalf("%d", r.code)
	}
	if len(h.writes()) != 1 {
		t.Fatalf("writes %v", h.writes())
	}
}

// ConfigMap data is not quiet (round 1 of the review).
func TestQuietConfigMapDataAsks(t *testing.T) {
	h, _ := quietHarness(t, "")
	ch := h.async("PATCH", cmPath, patch)
	a := h.next()
	if !strings.Contains(a.Quiet, "data.k") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
}

// Quiet mode off (the context was not named): the same write asks.
func TestQuietOffAsks(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.srv.SetQuiet(false)
	ch := h.async("PATCH", depPath, annPatch)
	a := h.next()
	if a.Quiet != "" {
		t.Fatalf("quiet reason with quiet mode off: %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	if len(h.writes()) != 0 {
		t.Fatal("written")
	}
}

// A rule that asks still asks (serve refuses --policy quiet with a policy
// file, so this guards the code, not a setup a person can make); so does a
// paused agent.
func TestQuietLeavesRulesAndPauseAlone(t *testing.T) {
	h, _ := quietHarness(t, `apiVersion: kube-belay.dev/v1alpha1
kind: Policy
rules:
  - name: deployments-ask
    match: {resources: [deployments]}
    action: ask
`)
	ch := h.async("PATCH", depPath, annPatch)
	a := h.next()
	if !strings.Contains(a.Quiet, "a rule asks: deployments-ask") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)

	h2, _ := quietHarness(t, "")
	h2.srv.pause()
	if r := h2.do("PATCH", depPath, annPatch, nil); r.code != 403 || !strings.Contains(r.body, "paused") {
		t.Fatalf("paused: %d %s", r.code, r.body)
	}
	if len(h2.writes()) != 0 {
		t.Fatal("written while paused")
	}
}

// A person's no to any write on an object keeps every write to that object
// from passing quietly for an hour, whatever its body or subresource
// (round 1: 2 → 5 refused, then 2 → 4 by /scale and 4 → 5 passed).
func TestQuietRemembersANoForTheObject(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.srv.SetQuiet(false)
	ch := h.async("PATCH", depPath, `{"spec":{"replicas":4}}`)
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	h.srv.SetQuiet(true)
	ch = h.async("PATCH", depPath, annPatch) // another body, another shape
	a := h.next()
	if !strings.Contains(a.Quiet, "you said no to a write to this object") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	if len(h.writes()) != 0 {
		t.Fatalf("writes %v", h.writes())
	}
}

// Scale ups are bounded per Deployment and session against the replicas
// first seen, not per step (round 1: 32 steps, 0 prompts, 306 replicas).
func TestQuietScaleUpIsBoundedInAll(t *testing.T) {
	h, _ := quietHarness(t, "")
	for _, n := range []string{"3", "4"} { // 2 → 3 → 4: within ×2 of 2
		if r := h.do("PATCH", depPath, `{"spec":{"replicas":`+n+`}}`, nil); r.code != 200 || h.q.Len() != 0 {
			t.Fatalf("to %s: %d %s", n, r.code, r.body)
		}
	}
	ch := h.async("PATCH", depPath, `{"spec":{"replicas":5}}`) // 4 → 5 is ×1.25, but 2 → 5 in all
	a := h.next()
	if !strings.Contains(a.Quiet, "first saw it") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
}

// A quiet write the API server refused is not counted, and the agent is
// not told it passed (review round 2, R4).
func TestQuietRefusedByTheServerIsNotCounted(t *testing.T) {
	h, out := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.failReal = 409
	h.fake.mu.Unlock()
	r := h.do("PATCH", depPath, annPatch, nil)
	if r.code != 409 || strings.Contains(strings.Join(r.warning, "|"), "passed without asking") {
		t.Fatalf("%d %v", r.code, r.warning)
	}
	if h.srv.QuietTotal() != 0 || !strings.Contains(out.all(), "refused by the API server (changed in between), not counted") {
		t.Fatalf("count %d\n%s", h.srv.QuietTotal(), out.all())
	}
}

// A flood of quiet writes switches quiet mode off for the session.
func TestQuietFloodSwitchesItOff(t *testing.T) {
	h, out := quietHarness(t, "")
	for i := 0; i < QuietFlood; i++ {
		if r := h.do("PATCH", depPath, fmt.Sprintf(`{"metadata":{"annotations":{"example.com/n":"%d"}}}`, i), nil); r.code != 200 {
			t.Fatalf("%d: %d %s", i, r.code, r.body)
		}
	}
	// The 21st within the minute asks, and quiet mode goes off.
	ch := h.async("PATCH", depPath, `{"metadata":{"annotations":{"example.com/n":"x"}}}`)
	a := h.next()
	if !strings.Contains(a.Quiet, "more than 20 quiet writes") {
		t.Fatalf("reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	if h.srv.Quiet() || !strings.Contains(out.all(), "quiet mode is OFF for the rest of this session") {
		t.Fatalf("quiet %v\n%s", h.srv.Quiet(), out.all())
	}
}

// An answer larger than kube-belay keeps to compare is passed on whole, the
// write is still printed, counted and logged, and the person and the agent
// are told it could not be compared (review round 2, F5: the handler gave
// up after the write, with no line and no count).
func TestQuietHugeAnswer(t *testing.T) {
	old := QuietAnswerLimit
	QuietAnswerLimit = 64 << 10
	t.Cleanup(func() { QuietAnswerLimit = old })
	h, out := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.objs[depPath]["metadata"].(map[string]any)["annotations"].(map[string]any)["example.com/big"] = strings.Repeat("<", QuietAnswerLimit+1024)
	h.fake.mu.Unlock()
	r := h.do("PATCH", depPath, annPatch, nil)
	if r.code != 200 || len(r.body) < QuietAnswerLimit {
		t.Fatalf("%d, %d bytes", r.code, len(r.body))
	}
	if !strings.Contains(strings.Join(r.warning, "|"), "too large") {
		t.Fatalf("warnings %v", r.warning)
	}
	if h.srv.QuietTotal() != 1 || !strings.Contains(out.all(), "could not compare it") {
		t.Fatalf("count %d\n%s", h.srv.QuietTotal(), out.all())
	}
}

// A write that quiet mode asks is shown and sent exactly as the agent sent
// it: no precondition added on the asked path (review round 3).
func TestQuietAskedWriteIsTheAgentsBytes(t *testing.T) {
	h, _ := quietHarness(t, "")
	body := `{"metadata":{"labels":{"x":"y"},"annotations":{"example.com/owner":"bob"}}}`
	ch := h.async("PATCH", depPath, body)
	a := h.next()
	if string(a.Req.Body) != body {
		t.Fatalf("the box holds %s", a.Req.Body)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	if r := wait(t, ch); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if w := h.writes(); len(w) != 1 || w[0] != "PATCH "+depPath+" "+body {
		t.Fatalf("writes %v", w)
	}
}

// Review round 4, F1: an approved scale down never raises the base: after
// 2 → 4 quiet and an approved 4 → 3, 3 → 5 asks (5 is more than twice 2).
func TestQuietApprovedScaleDownNeverRaisesTheBase(t *testing.T) {
	h, _ := quietHarness(t, "")
	if r := h.do("PATCH", depPath, `{"spec":{"replicas":4}}`, nil); r.code != 200 || h.q.Len() != 0 {
		t.Fatalf("2 → 4: %d %s", r.code, r.body)
	}
	ch := h.async("PATCH", depPath, `{"spec":{"replicas":3}}`)
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Allow})
	wait(t, ch)
	ch = h.async("PATCH", depPath, `{"spec":{"replicas":5}}`)
	a := h.next()
	if !strings.Contains(a.Quiet, "first saw it") {
		t.Fatalf("reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
}

// Review round 4, F2: no answer from the API server (kube-belay's own
// 502) is not "the API server answered": the write may have been stored.
func TestQuietNoAnswerFromTheAPIServer(t *testing.T) {
	h, out := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.dropReal = true
	h.fake.mu.Unlock()
	h.do("PATCH", depPath, annPatch, nil)
	if !strings.Contains(out.all(), "!!!") || !strings.Contains(out.all(), "no answer from the API server; the write may have been stored; the object now holds what the dry run showed: stored") || strings.Contains(out.all(), "answered HTTP 502") {
		t.Fatalf("serve output:\n%s", out.all())
	}
	found := false
	for _, e := range h.verifyLog() {
		found = found || e.Event == "quiet_unknown"
	}
	if !found || len(h.writes()) != 1 {
		t.Fatalf("log quiet_unknown %v, writes %v", found, h.writes())
	}
}

// Review round 4, F3: the body that went out is in the log.
func TestQuietLogsTheSentBody(t *testing.T) {
	h, _ := quietHarness(t, "")
	if r := h.do("PATCH", depPath, annPatch, nil); r.code != 200 {
		t.Fatalf("%d", r.code)
	}
	sent := h.writes()[0][len("PATCH "+depPath+" "):]
	for _, e := range h.verifyLog() {
		if e.Verdict != nil && e.Verdict.By == "quiet" && e.Verdict.Sent != sent {
			t.Fatalf("sent %q, logged %q", sent, e.Verdict.Sent)
		}
	}
}

// Review round 4, F6: at shutdown kube-belay waits for a quiet write in
// flight, and says what is unknown about one still unfinished.
func TestQuietWaitAtShutdown(t *testing.T) {
	h, out := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.delayReal = 2 * time.Second
	h.fake.mu.Unlock()
	ch := h.async("PATCH", depPath, annPatch)
	deadline := time.Now().Add(3 * time.Second)
	for {
		h.srv.qs.mu.Lock()
		n := len(h.srv.qs.inflight)
		h.srv.qs.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := h.srv.WaitQuiet(100 * time.Millisecond); n != 1 || !strings.Contains(out.all(), "kube-belay stopped while this quiet write was in flight") {
		t.Fatalf("%d unfinished\n%s", n, out.all())
	}
	wait(t, ch)
	if n := h.srv.WaitQuiet(time.Second); n != 0 {
		t.Fatalf("%d still unfinished", n)
	}
}

// Review round 5: at most 20 pods a session are added quietly, across all
// Deployments; the QUIET line shows the running total.
func TestQuietPodBudget(t *testing.T) {
	h, out := quietHarness(t, "")
	h.srv.qs.mu.Lock()
	h.srv.qs.podsAdded = 17
	h.srv.qs.mu.Unlock()
	if r := h.do("PATCH", depPath, `{"spec":{"replicas":3}}`, nil); r.code != 200 || h.q.Len() != 0 {
		t.Fatalf("2 → 3: %d", r.code)
	}
	if !strings.Contains(out.all(), "18 of 20 pods added quietly this session") {
		t.Fatalf("serve output:\n%s", out.all())
	}
	ch := h.async("PATCH", depPath, `{"spec":{"replicas":6}}`)
	a := h.next()
	if !strings.Contains(a.Quiet, "pods a session") {
		t.Fatalf("reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
}

// Review round 5: a prompt on an object that times out counts as a no for
// the hour-long block.
func TestQuietTimeoutCountsAsANo(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.srv.SetHold(200 * time.Millisecond)
	if r := h.do("PATCH", depPath, `{"metadata":{"labels":{"x":"y"}}}`, nil); r.code != 403 {
		t.Fatalf("%d", r.code)
	}
	// Nobody answered; the ask waits, detached. The object is blocked
	// already.
	if !h.srv.quietRefused("obj\x00apps\x00deployments\x00default\x00web") {
		t.Fatal("a timed-out prompt did not block the object")
	}
	h.q.StopAll(approve.Verdict{Action: policy.Deny, By: "kube-belay"})
}

// Review round 6: a quiet scale up the API server refused gives its pods
// back, so the session count is what was added.
func TestQuietRefusedScaleUpGivesThePodsBack(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.failReal = 409
	h.fake.mu.Unlock()
	h.do("PATCH", depPath, `{"spec":{"replicas":3}}`, nil)
	h.srv.qs.mu.Lock()
	n := h.srv.qs.podsAdded
	h.srv.qs.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d pods counted", n)
	}
}

// Review round 7: a 5xx answer to a quiet write may mean it was stored:
// a !!! line, counted, pods kept, and the object read to tell which.
func TestQuietAmbiguousAnswerIsMaybeStored(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(f *fake)
		want  string
	}{
		{"stored, then 504", func(f *fake) { f.storeThenFail = 504 }, "stored"},
		{"not stored, 503", func(f *fake) { f.failReal = 503 }, "not stored"},
	} {
		h, out := quietHarness(t, "")
		h.fake.mu.Lock()
		c.setup(h.fake)
		h.fake.mu.Unlock()
		h.do("PATCH", depPath, `{"spec":{"replicas":3}}`, nil)
		h.srv.qs.mu.Lock()
		pods, total := h.srv.qs.podsAdded, h.srv.qs.total
		h.srv.qs.mu.Unlock()
		if pods != 1 || total != 1 {
			t.Errorf("%s: pods %d total %d", c.name, pods, total)
		}
		if !strings.Contains(out.all(), "!!!") || !strings.Contains(out.all(), "the write may have been stored") || !strings.Contains(out.all(), c.want) {
			t.Errorf("%s: serve output:\n%s", c.name, out.all())
		}
	}
}

// Review round 7: kube-belay's own 502 for a quiet write does not tell the
// agent that nothing has been changed.
func TestQuietNoAnswerTextForTheAgent(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.fake.mu.Lock()
	h.fake.dropReal = true
	h.fake.mu.Unlock()
	r := h.do("PATCH", depPath, annPatch, nil)
	if r.code != 502 || strings.Contains(r.body, "Nothing has been changed") || !strings.Contains(r.body, "may have been stored") {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
