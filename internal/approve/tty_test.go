//go:build darwin || linux

package approve

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/simulate"
)

type ptyRig struct {
	t      *testing.T
	q      *Queue
	master interface{ Write([]byte) (int, error) }
	mu     sync.Mutex
	out    bytes.Buffer
	n      int
}

func newPTYRig(t *testing.T) *ptyRig {
	t.Helper()
	m, s, err := openPTY()
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	t.Cleanup(func() { m.Close(); s.Close() })
	r := &ptyRig{t: t, q: NewQueue(), master: m}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := m.Read(b)
			r.mu.Lock()
			r.out.Write(b[:n])
			r.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	tty := &TTY{In: s, Console: NewConsole(s)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go tty.Run(ctx, r.q)
	return r
}

func (r *ptyRig) submit(findings ...consequence.Finding) *Ask {
	r.n++
	a := NewAsk("#" + string(rune('0'+r.n)))
	a.Req = classify.Classify(httptest.NewRequest("DELETE", "/api/v1/namespaces/prod/configmaps/c", nil), nil)
	a.Findings = findings
	r.q.Submit(a)
	return a
}

func (r *ptyRig) waitFor(s string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		ok := strings.Count(r.out.String(), s) >= 1
		r.mu.Unlock()
		if ok {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func (r *ptyRig) countOf(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Count(r.out.String(), s)
}

func result(a *Ask, d time.Duration) (Verdict, bool) {
	select {
	case v := <-a.Result():
		return v, true
	case <-time.After(d):
		return Verdict{}, false
	}
}

// H1: a key typed before a prompt exists, the second key of a double tap,
// and a key pressed in the moment the prompt appears never answer it. A
// critical finding needs the word yes.
func TestTypeAheadNeverAnswers(t *testing.T) {
	r := newPTYRig(t)
	// 1. "y" typed while nothing is asked (cooked mode).
	r.master.Write([]byte("y"))
	time.Sleep(300 * time.Millisecond)
	a := r.submit()
	if v, ok := result(a, Guard+700*time.Millisecond); ok {
		t.Fatalf("a key typed before the prompt answered it: %+v", v)
	}
	r.master.Write([]byte("n"))
	if v, ok := result(a, 3*time.Second); !ok || v.Action != policy.Deny {
		t.Fatalf("deliberate n: %+v %v", v, ok)
	}

	// 2. A double tap: the first y answers, the second does not answer the
	// next prompt.
	a = r.submit()
	if !r.waitFor("Approve?", 3*time.Second) {
		t.Fatal("no prompt")
	}
	time.Sleep(Guard + 200*time.Millisecond)
	r.master.Write([]byte("yy"))
	if v, ok := result(a, 3*time.Second); !ok || v.Action != policy.Allow {
		t.Fatalf("y: %+v %v", v, ok)
	}
	b := r.submit()
	if v, ok := result(b, Guard+700*time.Millisecond); ok {
		t.Fatalf("the second y of a double tap answered the next prompt: %+v", v)
	}
	r.master.Write([]byte("n"))
	if _, ok := result(b, 3*time.Second); !ok {
		t.Fatal("no answer")
	}

	// 3. A key pressed right as the prompt is drawn is thrown away.
	prompts := r.countOf("Approve?")
	c := r.submit()
	for r.countOf("Approve?") == prompts {
		time.Sleep(5 * time.Millisecond)
	}
	r.master.Write([]byte("y"))
	if v, ok := result(c, Guard+700*time.Millisecond); ok {
		t.Fatalf("a key in the guard time answered: %+v", v)
	}
	r.master.Write([]byte("n"))
	result(c, 3*time.Second)

	// 4. Critical: y alone is not enough; "y" + something else goes back to
	// the prompt; y + "yes" approves.
	d := r.submit(consequence.Finding{ID: "KB102", Severity: consequence.Critical, Message: "data is destroyed"})
	if !r.waitFor("then type yes", 3*time.Second) {
		t.Fatal("no typed-yes prompt")
	}
	time.Sleep(Guard + 200*time.Millisecond)
	r.master.Write([]byte("y"))
	if !r.waitFor("Type yes and Enter", 3*time.Second) {
		t.Fatal("no confirmation line")
	}
	time.Sleep(Guard + 200*time.Millisecond)
	r.master.Write([]byte("y\n"))
	if v, ok := result(d, Guard+700*time.Millisecond); ok {
		t.Fatalf("approved without the word yes: %+v", v)
	}
	if !r.waitFor(`not approved: you typed "y"`, 3*time.Second) {
		t.Fatal("no refusal of the short answer")
	}
	time.Sleep(Guard + 300*time.Millisecond)
	r.master.Write([]byte("y"))
	time.Sleep(Guard + 300*time.Millisecond)
	r.master.Write([]byte("yes\n"))
	if v, ok := result(d, 3*time.Second); !ok || v.Action != policy.Allow {
		t.Fatalf("yes: %+v %v", v, ok)
	}
}

// H2: hostile text reaches the terminal only as visible escapes.
func TestConsoleShowsControlCharactersVisibly(t *testing.T) {
	var b bytes.Buffer
	c := NewConsole(&b)
	c.Printf("name %s", "evil\x1b[1A\x1b[2K\r fake\u202e\x9b")
	got := b.String()
	if strings.ContainsAny(got, "\x1b\r\u202e\u009b") || !strings.Contains(got, `evil\x1b[1A\x1b[2K\r fake\u202e\x9b`) {
		t.Fatalf("%q", got)
	}
}

// The prompt closes when its request's client goes away, and the next ask
// is shown.
func TestPromptClosesWhenTheAgentStopsWaiting(t *testing.T) {
	r := newPTYRig(t)
	a := r.submit()
	if !r.waitFor("Approve?", 3*time.Second) {
		t.Fatal("no prompt")
	}
	r.q.Cancel(a)
	if !r.waitFor("CLOSED #1: the agent stopped waiting", 3*time.Second) {
		t.Fatal("the prompt did not close")
	}
	b := r.submit()
	time.Sleep(Guard + 300*time.Millisecond)
	r.master.Write([]byte("n"))
	if v, ok := result(b, 3*time.Second); !ok || v.Action != policy.Deny {
		t.Fatalf("next ask: %+v %v", v, ok)
	}
}

// Wave 3: several writes from one client are asked one by one (the batch
// review and its "yes to the plain ones and the rest" went with [r]), and
// the key r answers nothing.
func TestOneByOneOnTheTerminal(t *testing.T) {
	r := newPTYRig(t)
	mk := func() *Ask {
		r.n++
		a := NewAsk("#" + string(rune('0'+r.n)))
		a.Req = classify.Classify(httptest.NewRequest("PATCH", "/api/v1/namespaces/shop/configmaps/c", nil), []byte("{}"))
		a.Peer = "127.0.0.1:5000"
		a.Sim = &simulate.Simulation{After: map[string]any{"kind": "ConfigMap"}} // a new object
		return a
	}
	a, b := mk(), mk()
	r.q.Submit(a, b)
	if !r.waitFor("#1 patch configmap/c in shop. Approve?", 3*time.Second) {
		t.Fatal("the first write was not asked on its own")
	}
	time.Sleep(Guard + 300*time.Millisecond)
	r.master.Write([]byte("r"))
	if _, ok := result(a, 500*time.Millisecond); ok {
		t.Fatal("r answered the prompt")
	}
	r.master.Write([]byte("y"))
	if v, ok := result(a, 3*time.Second); !ok || v.Action != policy.Allow {
		t.Fatalf("first: %+v %v", v, ok)
	}
	if !r.waitFor("#2 patch configmap/c in shop. Approve?", 3*time.Second) {
		t.Fatal("the second write was not asked on its own")
	}
	time.Sleep(Guard + 300*time.Millisecond)
	r.master.Write([]byte("n"))
	if v, ok := result(b, 3*time.Second); !ok || v.Action != policy.Deny {
		t.Fatalf("second: %+v %v", v, ok)
	}
}
