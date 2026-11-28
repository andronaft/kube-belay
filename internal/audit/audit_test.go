package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/consequence"
)

func write(t *testing.T, dir string, n int, at time.Time) *Writer {
	t.Helper()
	w, err := Open(dir, "s1")
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return at }
	for i := 0; i < n; i++ {
		e := Event{Event: "request", Req: "#1", Method: "DELETE", Path: "/api/v1/namespaces/shop",
			Findings: []consequence.Finding{{ID: "KB101", Severity: consequence.Critical, Message: `deletes "shop" → 23 objects <&>`}}}
		if err := w.Log(e); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func TestChainVerifies(t *testing.T) {
	dir := t.TempDir()
	day1 := time.Date(2026, 11, 27, 23, 59, 0, 0, time.UTC)
	w := write(t, dir, 3, day1)
	// The same session continues its chain on the next day, in a new file.
	w.now = func() time.Time { return day1.Add(2 * time.Minute) }
	for i := 0; i < 2; i++ {
		w.Log(Event{Event: "request", Req: "#2"})
	}
	w.Close()
	files, _ := Files(dir)
	if len(files) != 2 || !strings.HasSuffix(files[0], "2026-11-27-s1.jsonl") || !strings.HasSuffix(files[1], "2026-11-28-s1.jsonl") {
		t.Fatalf("files: %v", files)
	}
	n, anchor, p, err := Verify(files)
	if err != nil || p != nil {
		t.Fatalf("verify: %v %v", err, p)
	}
	if n != 5 || anchor != Genesis {
		t.Fatalf("n=%d anchor=%s", n, anchor)
	}
	evs, _ := Read(files)
	if evs[4].Seq != 5 || evs[0].Prev != Genesis || evs[1].Prev != evs[0].Hash {
		t.Fatalf("seq/prev wrong: %+v", evs[4])
	}
	if !strings.Contains(evs[0].Findings[0].Message, "<&>") {
		t.Error("HTML characters must not be escaped")
	}
	st, _ := os.Stat(files[0])
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
}

func TestTamperingIsFound(t *testing.T) {
	cases := map[string]func([][]byte) [][]byte{
		"edited value": func(l [][]byte) [][]byte {
			l[1] = bytes.Replace(l[1], []byte("DELETE"), []byte("GET"), 1)
			return l
		},
		"deleted line": func(l [][]byte) [][]byte { return append(l[:1], l[2:]...) },
		"reordered":    func(l [][]byte) [][]byte { l[1], l[2] = l[2], l[1]; return l },
		"hash removed": func(l [][]byte) [][]byte {
			i := bytes.LastIndex(l[2], []byte(`,"hash"`))
			l[2] = append(l[2][:i:i], '}')
			return l
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, 4, time.Now()).Close()
			files, _ := Files(dir)
			b, _ := os.ReadFile(files[0])
			lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
			lines = mutate(lines)
			if err := os.WriteFile(files[0], append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, p, err := Verify(files)
			if err != nil {
				t.Fatal(err)
			}
			if p == nil {
				t.Fatal("tampering not found")
			}
		})
	}
}

func TestRemovedOldFileIsReported(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	w := write(t, dir, 2, day)
	w.now = func() time.Time { return day.Add(24 * time.Hour) }
	w.Log(Event{Event: "request"})
	w.Log(Event{Event: "request"})
	w.Close()
	files, _ := Files(dir)
	os.Remove(files[0])
	files, _ = Files(dir)
	_, anchor, p, _ := Verify(files)
	if p != nil || anchor == Genesis {
		t.Fatalf("expected an intact chain that starts mid-way, got anchor=%s p=%v", anchor, p)
	}
}

func TestOpenRefusesASessionThatHasALog(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "2026-11-28-s.jsonl"), []byte("{\"v\":1}\n"), 0o600)
	if _, err := Open(dir, "s"); err == nil {
		t.Fatal("expected an error for a session that already has a log")
	}
	if _, err := Open(dir, "../x"); err == nil {
		t.Fatal("a session id with a path in it")
	}
}
