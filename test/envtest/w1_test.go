package envtest

// Wave 1 fix pack (28.11.2026): regression tests for the noise bugs a
// simulated working hour found. Each failed before its fix.

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/policy"
)

// outOfBandEvents are the out_of_band events in the audit log whose path
// contains sub.
func outOfBandEvents(t *testing.T, e *Env, sub string) []string {
	t.Helper()
	files, err := audit.Files(e.logDir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var ev audit.Event
			if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Event == "out_of_band" && strings.Contains(ev.Path, sub) {
				out = append(out, ev.Note)
			}
		}
		fh.Close()
	}
	return out
}

// An approved `kubectl scale` that waited for the person longer than the
// first out-of-band read (2 s) was reported as "changed (generation N → 0)
// NOT through kube-belay": the write's dry run read the Scale object, which
// has no generation, and that was compared with the Deployment's baseline.
func TestW1ApprovedScaleIsNotOutOfBand(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w1-scale")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.srv.WatchOutOfBand(ctx)

	ch := e.kubectlAsync("", "scale", "deployment/web", "-n", ns, "--replicas=4")
	a := e.next(t)
	if a.Req.Subresource != "scale" {
		t.Fatalf("scale request %+v", a.Req)
	}
	time.Sleep(3500 * time.Millisecond) // the first out-of-band read (2 s after the hold) sets the baseline
	e.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("scale: %s", r)
	}
	time.Sleep(3500 * time.Millisecond) // the read after the write (2 s) takes the new baseline
	if got := outOfBandEvents(t, e, "/namespaces/"+ns+"/"); len(got) != 0 {
		t.Errorf("an approved scale was logged as a change NOT through kube-belay: %q", got)
	}
	for _, l := range e.srv.OutOfBand() {
		if strings.Contains(l, " in "+ns+" ") {
			t.Errorf("out-of-band line for an approved scale: %s", l)
		}
	}
	// A change made around kube-belay afterwards is still seen.
	e.setup(t, "", "scale", "deployment/web", "-n", ns, "--replicas=1")
	deadline := time.Now().Add(40 * time.Second)
	for len(outOfBandEvents(t, e, "/namespaces/"+ns+"/")) == 0 && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
	}
	if got := outOfBandEvents(t, e, "/namespaces/"+ns+"/"); len(got) != 1 || !strings.Contains(got[0], "was changed (generation") {
		t.Errorf("a scale made around kube-belay after the approved one: %q", got)
	}
}
