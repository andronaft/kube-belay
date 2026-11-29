// Package audit writes the JSONL log: one line per event, each line chained
// to the one before by a sha256 hash, so edits and deletions show up in
// `kube-belay log verify`.
//
// The chain catches accidental edits and naive tampering. It does not stop
// someone with write access to the files (the agent runs as the same user)
// from rewriting the whole chain consistently.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/consequence"
)

// Event is one log line. Field order is fixed: the hash covers the exact
// bytes written.
type Event struct {
	V       int    `json:"v"`
	Seq     int64  `json:"seq"`
	TS      string `json:"ts"`
	Session string `json:"session"`
	Event   string `json:"event"` // session_start, request, decision, session_end

	Req     string `json:"req,omitempty"` // "#7"
	Context string `json:"context,omitempty"`
	Cluster string `json:"cluster,omitempty"`
	UA      string `json:"ua,omitempty"`
	Peer    string `json:"peer,omitempty"`

	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	Query    string `json:"query,omitempty"`
	Class    string `json:"class,omitempty"`
	Verb     string `json:"verb,omitempty"`
	Group    string `json:"group,omitempty"`
	Resource string `json:"resource,omitempty"`
	Sub      string `json:"sub,omitempty"`
	NS       string `json:"ns,omitempty"`
	Name     string `json:"name,omitempty"`
	Target   string `json:"target,omitempty"`

	BodySHA256 string `json:"bodySha256,omitempty"`
	BodyBytes  int    `json:"bodyBytes,omitempty"`
	ExecCmd    string `json:"exec,omitempty"`

	Sim      *Sim                  `json:"sim,omitempty"`
	Findings []consequence.Finding `json:"findings,omitempty"`
	Changes  []consequence.Change  `json:"changes,omitempty"` // Secret values redacted
	Policy   *PolicyRef            `json:"policy,omitempty"`
	Verdict  *Verdict              `json:"verdict,omitempty"`
	Status   int                   `json:"status,omitempty"` // HTTP status returned to the agent
	Note     string                `json:"note,omitempty"`

	Prev string `json:"prev"`
	Hash string `json:"hash,omitempty"`
}

// Sim is the dry-run summary.
type Sim struct {
	State    string       `json:"state"` // ok, rejected, unknown
	BeforeRV string       `json:"beforeRV,omitempty"`
	Changes  int          `json:"changes"`
	Warnings []string     `json:"warnings,omitempty"`
	Error    string       `json:"error,omitempty"`
	Blast    *blast.Blast `json:"blast,omitempty"`
}

// PolicyRef says which rule decided.
type PolicyRef struct {
	Rule   string `json:"rule"`
	Action string `json:"action"`
	File   string `json:"file,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Verdict is the final outcome for the request.
type Verdict struct {
	Action string `json:"action"` // allow, deny, held, rejected-by-server
	By     string `json:"by"`     // policy, person, grant, api-server, kube-belay, quiet
	Reason string `json:"reason,omitempty"`
	WaitMs int64  `json:"waitMs,omitempty"`
	Grant  string `json:"grant,omitempty"`
	// Shape is the change quiet mode recognised (By "quiet"), and Values
	// the fields it changes, old and new uncut (a value over 4 KiB as its
	// sha256 and length).
	Shape  string                   `json:"shape,omitempty"`
	Values []consequence.QuietValue `json:"values,omitempty"`
	// Sent is the body kube-belay forwarded for a quiet write (the agent's
	// patch re-encoded with a resourceVersion precondition; Deployments and
	// StatefulSets only, never a Secret), or its sha256 and length when
	// over 4 KiB.
	Sent string `json:"sent,omitempty"`
}

// Writer appends events to <dir>/<YYYY-MM-DD>-<session>.jsonl: one chain
// per session, in files of its own, so two `kube-belay serve` processes
// that share a log directory never interleave their chains (M2 of the
// round-1 review: both appended to one file and verify reported BROKEN
// after normal use). The writer holds a lock on its file while it runs,
// which `log verify` uses to tell a running session from one whose end is
// missing.
type Writer struct {
	mu      sync.Mutex
	dir     string
	day     string
	f       *os.File
	prev    string
	seq     int64
	session string
	now     func() time.Time
	closed  bool
}

// Genesis is the prev of the first line of every session.
const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

var sessionName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Open prepares a writer for one session. The session id becomes part of
// the file names, so it must be a plain name.
func Open(dir, session string) (*Writer, error) {
	if !sessionName.MatchString(session) {
		return nil, fmt.Errorf("log: session id %q is not a plain name", session)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files, err := Files(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if _, s := fileSession(f); s == session {
			return nil, fmt.Errorf("log: session %s already has a log in %s", session, dir)
		}
	}
	return &Writer{dir: dir, session: session, prev: Genesis, now: time.Now}, nil
}

// Dir returns the log directory.
func (w *Writer) Dir() string { return w.dir }

// LastHash is the hash of the last line written.
func (w *Writer) LastHash() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.prev
}

// Lines is the number of lines written.
func (w *Writer) Lines() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seq
}

// Log appends one event and fsyncs it.
func (w *Writer) Log(e Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("the log is closed")
	}
	now := w.now().UTC()
	day := now.Format("2006-01-02")
	if w.f == nil || day != w.day {
		if w.f != nil {
			w.f.Close()
		}
		f, err := os.OpenFile(filepath.Join(w.dir, day+"-"+w.session+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		lockFile(f)
		w.f, w.day = f, day
	}
	w.seq++
	e.V, e.Seq, e.TS, e.Session, e.Prev, e.Hash = 1, w.seq, now.Format("2006-01-02T15:04:05.000Z"), w.session, w.prev, ""
	line, hash, err := seal(e)
	if err != nil {
		return err
	}
	if _, err := w.f.Write(line); err != nil {
		return err
	}
	if err := w.f.Sync(); err != nil {
		return err
	}
	w.prev = hash
	return nil
}

// Close closes the current file. Later events are refused: a request that
// finishes after serve stopped must not open a new file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// seal marshals e without its hash, hashes the bytes and appends the hash
// as the last field.
func seal(e Event) ([]byte, string, error) {
	e.Hash = ""
	b, err := marshal(e)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	hash := "sha256:" + hex.EncodeToString(sum[:])
	line := append(b[:len(b)-1:len(b)-1], []byte(`,"hash":"`+hash+`"}`+"\n")...)
	return line, hash, nil
}

func marshal(e Event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

const hashSuffixLen = len(`,"hash":"sha256:`) + 64 + len(`"}`)

// unseal splits a line into the hashed bytes and the stored hash.
func unseal(line []byte) (body []byte, hash string, ok bool) {
	if len(line) < hashSuffixLen+2 {
		return nil, "", false
	}
	suffix := line[len(line)-hashSuffixLen:]
	if !bytes.HasPrefix(suffix, []byte(`,"hash":"sha256:`)) || !bytes.HasSuffix(suffix, []byte(`"}`)) {
		return nil, "", false
	}
	hash = string(suffix[len(`,"hash":"`) : len(suffix)-2])
	body = append(append([]byte{}, line[:len(line)-hashSuffixLen]...), '}')
	return body, hash, true
}

// Files lists the log files in a directory, oldest first.
func Files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// fileSession splits "<day>-<session>.jsonl" (session "" for the one-chain
// files of v0.1, "<day>.jsonl").
func fileSession(path string) (day, session string) {
	n := strings.TrimSuffix(filepath.Base(path), ".jsonl")
	if len(n) < 10 {
		return n, ""
	}
	day = n[:10]
	if len(n) > 11 && n[10] == '-' {
		session = n[11:]
	}
	return day, session
}

// Problem is the first broken place in a chain.
type Problem struct {
	File   string
	Line   int
	Reason string
}

func (p *Problem) Error() string { return fmt.Sprintf("%s line %d: %s", p.File, p.Line, p.Reason) }

// Session is what verify found about one session's chain.
type Session struct {
	ID    string
	Files []string
	Lines int
	// FromStart is set when the chain starts at Genesis with seq 1: no
	// line before it is missing.
	FromStart bool
	// Ended is set when the last line is the session_end event.
	Ended bool
	// Running is set when a kube-belay process still holds the session's
	// file open.
	Running  bool
	LastHash string
	Problem  *Problem
}

// Report is the result of verifying a set of log files.
type Report struct {
	Lines    int
	Sessions []*Session
}

// Problem is the first problem of any session (nil when every chain is
// intact).
func (r *Report) Problem() *Problem {
	for _, s := range r.Sessions {
		if s.Problem != nil {
			return s.Problem
		}
	}
	return nil
}

// Find returns the session whose line has this hash, and whether it is the
// session's last line.
func (r *Report) Find(hash string) (*Session, bool, bool) {
	for _, s := range r.Sessions {
		if s.LastHash == hash {
			return s, true, true
		}
	}
	return nil, false, false
}

// VerifyFiles recomputes every session's chain over the files: each line's
// hash, the link to the line before, and that seq goes up by one, so a
// line removed anywhere before the last one is found. What a chain cannot
// show by itself is lines cut from its end; Ended and Running say whether
// the session closed normally, and an expected last hash (printed by
// `serve` when it stops) pins the end (see Report.Find).
func VerifyFiles(files []string) (*Report, error) {
	rep := &Report{}
	bySession := map[string]*Session{}
	hashes := map[string]map[string]bool{}
	var order []string
	for _, f := range files {
		_, id := fileSession(f)
		s, ok := bySession[id]
		if !ok {
			s = &Session{ID: id}
			bySession[id] = s
			hashes[id] = map[string]bool{}
			order = append(order, id)
		}
		s.Files = append(s.Files, f)
	}
	for _, id := range order {
		s := bySession[id]
		var prev string
		var seq int64
		var lastEvent string
		for _, path := range s.Files {
			f, err := os.Open(path)
			if err != nil {
				return rep, err
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 1<<20), 16<<20)
			line := 0
			for sc.Scan() && s.Problem == nil {
				line++
				raw := sc.Bytes()
				if len(bytes.TrimSpace(raw)) == 0 {
					continue
				}
				s.Lines++
				rep.Lines++
				body, hash, ok := unseal(raw)
				if !ok {
					s.Problem = &Problem{path, line, "no hash at the end of the line"}
					break
				}
				sum := sha256.Sum256(body)
				if got := "sha256:" + hex.EncodeToString(sum[:]); got != hash {
					s.Problem = &Problem{path, line, "the line was changed after it was written (hash does not match)"}
					break
				}
				var e Event
				if err := json.Unmarshal(raw, &e); err != nil {
					s.Problem = &Problem{path, line, "not valid JSON"}
					break
				}
				switch {
				case s.Lines == 1:
					s.FromStart = e.Prev == Genesis && (e.Seq == 1 || id == "")
				case e.Prev != prev:
					s.Problem = &Problem{path, line, "the chain is broken here: a line before it was removed, added or reordered"}
				case id != "" && e.Seq != seq+1:
					s.Problem = &Problem{path, line, fmt.Sprintf("line seq %d follows seq %d: %d line(s) are missing", e.Seq, seq, e.Seq-seq-1)}
				}
				if id != "" && e.Session != id && s.Problem == nil {
					s.Problem = &Problem{path, line, fmt.Sprintf("a line of session %s in the file of session %s", e.Session, id)}
				}
				prev, seq, lastEvent = hash, e.Seq, e.Event
				hashes[id][hash] = true
			}
			err = sc.Err()
			f.Close()
			if err != nil {
				return rep, err
			}
		}
		s.LastHash = prev
		s.Ended = lastEvent == "session_end"
		if len(s.Files) > 0 {
			s.Running = locked(s.Files[len(s.Files)-1])
		}
		rep.Sessions = append(rep.Sessions, s)
	}
	return rep, nil
}

// Verify is VerifyFiles in short: the number of lines, Genesis when every
// chain starts at its beginning (else the first line's prev of one that
// does not), and the first problem.
func Verify(files []string) (int, string, *Problem, error) {
	rep, err := VerifyFiles(files)
	if err != nil {
		return 0, "", nil, err
	}
	anchor := Genesis
	for _, s := range rep.Sessions {
		if !s.FromStart {
			anchor = "mid-chain"
		}
	}
	return rep.Lines, anchor, rep.Problem(), nil
}

// Read returns all events of the files, oldest first (by time, so the
// lines of sessions that ran at the same time interleave as they
// happened).
func Read(files []string) ([]Event, error) {
	var out []Event
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		r := bufio.NewReader(f)
		for {
			line, err := r.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				var e Event
				if json.Unmarshal(line, &e) == nil {
					out = append(out, e)
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				return nil, err
			}
		}
		f.Close()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}
