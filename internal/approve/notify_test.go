//go:build darwin || linux

package approve

import (
	"context"
	"testing"
	"time"
)

// serve --notify: the terminal calls Notify once for every prompt it
// shows, with the request the prompt is about, before any key is read.
func TestNotifyOncePerPrompt(t *testing.T) {
	m, s, err := openPTY()
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	t.Cleanup(func() { m.Close(); s.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			if _, err := m.Read(b); err != nil {
				return
			}
		}
	}()
	q := NewQueue()
	got := make(chan string, 8)
	tty := &TTY{In: s, Console: NewConsole(s), Notify: func(a *Ask, more int) { got <- a.ID }}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go tty.Run(ctx, q)
	r := &ptyRig{t: t, q: q, master: m}
	a := r.submit()
	select {
	case id := <-got:
		if id != a.ID {
			t.Fatalf("notified about %s, the prompt is %s", id, a.ID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification for a waiting request")
	}
	select {
	case id := <-got:
		t.Fatalf("a second notification (%s) for the same prompt", id)
	case <-time.After(Guard + 200*time.Millisecond):
	}
	// Answer the prompt, so the terminal goroutine is not left reading
	// keys when the pseudo-terminal closes (its descriptor number is
	// reused by the next test's).
	if _, err := m.Write([]byte("n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.Result():
	case <-time.After(5 * time.Second):
		t.Fatal("the prompt was not answered")
	}
}
