package proxy

import (
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

func quietHarness(t *testing.T, pol string) (*harness, *lines) {
	h := newHarness(t, pol, 5*time.Second)
	h.fake.quiet = true // no Warning header on the dry run (it would be KB153)
	out := &lines{}
	h.srv.Out = out
	h.srv.SetQuiet(true)
	return h, out
}

// A recognised change passes without a prompt, is logged with its shape,
// counted in the serve terminal, and the agent is told it passed under
// quiet mode.
func TestQuietPassesARecognisedWrite(t *testing.T) {
	h, out := quietHarness(t, "")
	r := h.do("PATCH", cmPath, patch, nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if w := h.writes(); len(w) != 1 || w[0] != "PATCH "+cmPath+" "+patch {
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
			if e.Verdict.Action != "allow" || e.Verdict.Shape != "configmap-data" || !strings.Contains(e.Verdict.Reason, "data.k") {
				t.Fatalf("verdict %+v", e.Verdict)
			}
		}
	}
	if !found {
		t.Fatal("no quiet verdict in the log")
	}
	if h.srv.QuietTotal() != 1 {
		t.Fatalf("count %d", h.srv.QuietTotal())
	}
	// The count is printed before the next other line.
	h.srv.printf("next line")
	if got := out.all(); !strings.Contains(got, "1 write(s) passed quietly since") || !strings.Contains(got, "1 this session") || !strings.Contains(got, "patch configmap/cm in default (ConfigMap data.k)") {
		t.Fatalf("serve output:\n%s", got)
	}
}

// The same write sent twice with different bodies: the second one also
// adds a label, and is asked, with quiet mode's reason in the box.
func TestQuietAsksWhatItDoesNotRecognise(t *testing.T) {
	h, _ := quietHarness(t, "")
	if r := h.do("PATCH", cmPath, patch, nil); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	ch := h.async("PATCH", cmPath, `{"metadata":{"labels":{"x":"y"}},"data":{"k":"newer"}}`)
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

// Quiet mode off (the context was not named): the same write asks.
func TestQuietOffAsks(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.srv.SetQuiet(false)
	ch := h.async("PATCH", cmPath, patch)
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

// A rule of the person's that asks still asks; so does a paused agent.
func TestQuietLeavesRulesAndPauseAlone(t *testing.T) {
	h, _ := quietHarness(t, `apiVersion: kube-belay.dev/v1alpha1
kind: Policy
rules:
  - name: configmaps-ask
    match: {resources: [configmaps]}
    action: ask
`)
	ch := h.async("PATCH", cmPath, patch)
	a := h.next()
	if !strings.Contains(a.Quiet, "a rule asks: configmaps-ask") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)

	h2, _ := quietHarness(t, "")
	h2.srv.pause()
	if r := h2.do("PATCH", cmPath, patch, nil); r.code != 403 || !strings.Contains(r.body, "paused") {
		t.Fatalf("paused: %d %s", r.code, r.body)
	}
	if len(h2.writes()) != 0 {
		t.Fatal("written while paused")
	}
}

// A person's no to a request keeps the same request from passing quietly
// later (asked first because a rule asked, here; in life because the
// autoscalers could not be read for a moment).
func TestQuietRemembersANo(t *testing.T) {
	h, _ := quietHarness(t, "")
	h.srv.SetQuiet(false)
	ch := h.async("PATCH", cmPath, patch)
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	h.srv.SetQuiet(true)
	ch = h.async("PATCH", cmPath, patch)
	a := h.next()
	if !strings.Contains(a.Quiet, "you said no to this same request") {
		t.Fatalf("quiet reason %q", a.Quiet)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	// Another body is another request.
	if r := h.do("PATCH", cmPath, `{"data":{"k":"other"}}`, nil); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if len(h.writes()) != 1 {
		t.Fatalf("writes %v", h.writes())
	}
}
