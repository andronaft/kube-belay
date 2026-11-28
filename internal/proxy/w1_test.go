package proxy

// Wave 1 fix pack (28.11.2026): regression tests. Each failed before its fix.

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

// Reads flooded the approval terminal (kubectl drain's polling printed 30
// lines in 30 s, and a prompt scrolled away). They are counted: one line
// before the next other line, and at most every ReadsEvery while reads go
// on. --show-reads prints each one again. The log has every read either way.
func TestW1ReadsAreCountedNotPrinted(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	out := &lines{}
	h.srv.Out = out
	h.fake.quiet = true
	var mu sync.Mutex
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	h.srv.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	for i := 0; i < 3; i++ {
		if r := h.do("GET", cmPath, "", nil); r.code != 200 {
			t.Fatalf("read: %d", r.code)
		}
		step(time.Second)
	}
	if strings.Contains(out.all(), "pass   GET") || strings.Contains(out.all(), "read(s) passed") {
		t.Fatalf("reads printed before anything else happened:\n%s", out.all())
	}
	ch := h.async("PATCH", cmPath, `{"data":{"k":"new"}}`)
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	got := out.all()
	i, j := strings.Index(got, "3 read(s) passed since 10:00:00"), strings.Index(got, "HOLD")
	if i < 0 || j < 0 || i > j {
		t.Errorf("the count of the reads is not printed before the HOLD line:\n%s", got)
	}

	// A long stream of reads: one count line per ReadsEvery, not one per read.
	out.mu.Lock()
	out.l = nil
	out.mu.Unlock()
	for i := 0; i < 30; i++ {
		h.do("GET", cmPath, "", nil)
		step(time.Second)
	}
	if n := strings.Count(out.all(), "read(s) passed"); n < 2 || n > 3 {
		t.Errorf("30 reads in 30 s gave %d count lines:\n%s", n, out.all())
	}

	h.srv.SetShowReads(true)
	h.do("GET", cmPath, "", nil)
	if !strings.Contains(out.all(), "read   pass   GET configmap/cm in default") {
		t.Errorf("--show-reads does not print the read:\n%s", out.all())
	}
	n := 0
	for _, e := range h.verifyLog() {
		if e.Event == "request" && e.Method == "GET" && e.Path == cmPath {
			n++
		}
	}
	if n != 34 {
		t.Errorf("the log has %d of the 34 reads", n)
	}
}
