package audit

import (
	"os"
	"strings"
	"testing"
)

// M2: two serve processes (two contexts) share the default log directory.
// Each session has its own chain and its own files.
func TestTwoWritersSameDir(t *testing.T) {
	d := t.TempDir()
	a, _ := Open(d, "ctx-a")
	b, _ := Open(d, "ctx-b")
	for i := 0; i < 3; i++ {
		a.Log(Event{Event: "request"})
		b.Log(Event{Event: "request"})
	}
	a.Close()
	b.Close()
	files, _ := Files(d)
	n, anchor, p, err := Verify(files)
	if p != nil || err != nil || n != 6 || anchor != Genesis || len(files) != 2 {
		t.Errorf("two writers: %d lines, files %v, anchor %s: %v %v", n, files, anchor, p, err)
	}
}

// M2: lines removed from the middle are found by the seq numbers too, and
// lines cut from the end show up as a session without its end, or against
// the last hash that serve printed.
func TestTailTruncation(t *testing.T) {
	d := t.TempDir()
	w, _ := Open(d, "s")
	for i := 0; i < 4; i++ {
		w.Log(Event{Event: "request", Req: "#x"})
	}
	w.Log(Event{Event: "session_end"})
	last := w.LastHash()
	w.Close()
	files, _ := Files(d)
	rep, _ := VerifyFiles(files)
	if s := rep.Sessions[0]; rep.Problem() != nil || !s.Ended || s.Running || s.LastHash != last || !s.FromStart {
		t.Fatalf("intact: %+v %v", s, rep.Problem())
	}
	b, _ := os.ReadFile(files[0])
	lines := strings.SplitAfter(string(b), "\n")
	os.WriteFile(files[0], []byte(strings.Join(lines[:2], "")), 0o600) // keep 2 of 5
	rep, _ = VerifyFiles(files)
	s := rep.Sessions[0]
	if rep.Problem() != nil || s.Ended || s.Running {
		t.Fatalf("cut: the session must show as ended without session_end: %+v", s)
	}
	if _, found, _ := rep.Find(last); found {
		t.Fatal("the expected last hash must be missing after a cut")
	}
}

// The writer's lock tells a running session from one that lost its end.
func TestRunningSessionIsLocked(t *testing.T) {
	d := t.TempDir()
	w, _ := Open(d, "live")
	w.Log(Event{Event: "session_start"})
	files, _ := Files(d)
	rep, _ := VerifyFiles(files)
	if !rep.Sessions[0].Running {
		t.Error("a session whose writer is open must show as running")
	}
	w.Close()
	rep, _ = VerifyFiles(files)
	if rep.Sessions[0].Running {
		t.Error("closed session still shows as running")
	}
}
