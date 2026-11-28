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
	By     string `json:"by"`     // policy, person, grant, api-server, kube-belay
	Reason string `json:"reason,omitempty"`
	WaitMs int64  `json:"waitMs,omitempty"`
	Grant  string `json:"grant,omitempty"`
}

// Writer appends events to <dir>/<YYYY-MM-DD>.jsonl.
type Writer struct {
	mu      sync.Mutex
	dir     string
	day     string
	f       *os.File
	prev    string
	seq     int64
	session string
	now     func() time.Time
}

// Genesis is the prev of the very first line.
const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Open prepares a writer. The chain continues from the newest existing file.
func Open(dir, session string) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	w := &Writer{dir: dir, session: session, prev: Genesis, now: time.Now}
	files, err := Files(dir)
	if err != nil {
		return nil, err
	}
	if len(files) > 0 {
		last, seq, err := lastLine(files[len(files)-1])
		if err != nil {
			return nil, err
		}
		if last != "" {
			w.prev, w.seq = last, seq
		}
	}
	return w, nil
}

// Dir returns the log directory.
func (w *Writer) Dir() string { return w.dir }

// LastHash is the hash of the last line written.
func (w *Writer) LastHash() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.prev
}

// Log appends one event and fsyncs it.
func (w *Writer) Log(e Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now().UTC()
	day := now.Format("2006-01-02")
	if w.f == nil || day != w.day {
		if w.f != nil {
			w.f.Close()
		}
		f, err := os.OpenFile(filepath.Join(w.dir, day+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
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

// Close closes the current file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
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

func lastLine(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	var last []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) > 0 {
			last = append(last[:0], sc.Bytes()...)
		}
	}
	if err := sc.Err(); err != nil {
		return "", 0, err
	}
	if last == nil {
		return "", 0, nil
	}
	_, hash, ok := unseal(last)
	if !ok {
		return "", 0, fmt.Errorf("%s: the last line has no hash; run kube-belay log verify", path)
	}
	var e Event
	_ = json.Unmarshal(last, &e)
	return hash, e.Seq, nil
}

// Problem is the first broken place in the chain.
type Problem struct {
	File   string
	Line   int
	Reason string
}

func (p *Problem) Error() string { return fmt.Sprintf("%s line %d: %s", p.File, p.Line, p.Reason) }

// Verify recomputes the chain over the files (in the given order) and
// returns the number of lines checked, the prev hash of the first line
// (Genesis when the chain is complete from the start) and the first
// problem, if any.
func Verify(files []string) (int, string, *Problem, error) {
	prev, anchor := "", ""
	n := 0
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return n, anchor, nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		line := 0
		for sc.Scan() {
			line++
			raw := sc.Bytes()
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			n++
			body, hash, ok := unseal(raw)
			if !ok {
				f.Close()
				return n, anchor, &Problem{path, line, "no hash at the end of the line"}, nil
			}
			sum := sha256.Sum256(body)
			if got := "sha256:" + hex.EncodeToString(sum[:]); got != hash {
				f.Close()
				return n, anchor, &Problem{path, line, "the line was changed after it was written (hash does not match)"}, nil
			}
			var e Event
			if err := json.Unmarshal(raw, &e); err != nil {
				f.Close()
				return n, anchor, &Problem{path, line, "not valid JSON"}, nil
			}
			if n == 1 {
				// The chain may start mid-way when older files were removed;
				// the caller can compare the anchor with Genesis.
				anchor = e.Prev
			} else if e.Prev != prev {
				f.Close()
				return n, anchor, &Problem{path, line, "the chain is broken here: a line before it was removed, added or reordered"}, nil
			}
			prev = hash
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			return n, anchor, nil, err
		}
	}
	return n, anchor, nil, nil
}

// Read returns all events of the files, oldest first.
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
	return out, nil
}
