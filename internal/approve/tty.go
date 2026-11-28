package approve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Console serialises output to the serve terminal, so request lines do not
// tear the approval prompt apart. Everything it prints through Printf is
// sanitised (textsafe.Lines): text from the cluster or the agent reaches the
// terminal only with its control, bidi and zero-width characters made
// visible, whatever path it took to get here (H2 of the round-1 review).
type Console struct {
	mu     sync.Mutex
	out    io.Writer
	raw    bool
	prompt string
}

// NewConsole writes to out.
func NewConsole(out io.Writer) *Console { return &Console{out: out} }

// Printf prints one or more lines above the prompt.
func (c *Console) Printf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := textsafe.Lines(fmt.Sprintf(format, args...), false)
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	if c.prompt != "" {
		fmt.Fprint(c.out, "\r\033[K")
	}
	c.write(s)
	if c.prompt != "" {
		c.write(c.prompt)
	}
}

// Bell rings the terminal bell.
func (c *Console) Bell() {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprint(c.out, "\a")
}

func (c *Console) write(s string) {
	if c.raw {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	fmt.Fprint(c.out, s)
}

func (c *Console) setPrompt(p string, raw bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p = textsafe.Lines(p, false)
	c.prompt, c.raw = p, raw
	if p != "" {
		c.write(p)
	}
}

// Guard is how long after a prompt is drawn keys are ignored. Keys typed
// before a prompt existed, or in the moment it appears, never answer it
// (H1 of the round-1 review: a "y" typed while nothing was asked, or the
// second y of a double tap, approved the next request instantly).
var Guard = 400 * time.Millisecond

// TTY is the frontend for people: it reads keys from the terminal that runs
// `kube-belay serve`. That terminal belongs to the person; the agent runs
// somewhere else and has no way to type into it short of injecting
// keystrokes into another window.
type TTY struct {
	In      *os.File
	Console *Console
	Bell    bool

	mu      sync.Mutex
	restore func()
}

// IsTerminal reports whether f is an interactive terminal.
func IsTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// Close puts the terminal back into normal mode.
func (t *TTY) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.restore != nil {
		t.restore()
		t.restore = nil
	}
}

// errCancelled is returned when the ask on screen is withdrawn.
var errCancelled = errors.New("the agent stopped waiting")

// Run answers asks until ctx ends.
func (t *TTY) Run(ctx context.Context, q *Queue) error {
	for {
		a, err := q.Next(ctx)
		if err != nil {
			return err
		}
		if batch := q.Batch(a); len(batch) > 1 && anyRestCovered(batch) {
			done, err := t.askBatch(q, batch)
			if err != nil {
				return err
			}
			if done {
				continue
			}
		}
		v, err := t.ask(a)
		if errors.Is(err, errCancelled) {
			t.Console.Printf("  → CLOSED %s: the agent stopped waiting (its command was cancelled or timed out). Nothing was sent.", a.ID)
			continue
		}
		if err != nil {
			return err
		}
		q.Answer(a, v)
		c := t.Console
		switch {
		case v.By != "":
			c.Printf("  → REJECTED %s: %s", a.ID, v.Note)
		case v.Action == policy.Allow && v.Rest:
			c.Printf("  → APPROVED %s by you, and the rest of this command (from %s)", a.ID, a.Peer)
		case v.Action == policy.Allow && v.Similar:
			c.Printf("  → APPROVED %s by you, and for 10 minutes: %s", a.ID, SimilarScope(a))
		case v.Action == policy.Allow:
			c.Printf("  → APPROVED %s by you", a.ID)
		case v.Note != "":
			c.Printf("  → REJECTED %s by you: %q", a.ID, v.Note)
		default:
			c.Printf("  → REJECTED %s by you", a.ID)
		}
		if a.Detached() && v.Action == policy.Allow {
			c.Printf("    The agent stopped waiting before you answered. Your yes is kept for 15 minutes: the exact same request goes through once, if it still does the same.")
		}
		if v.By != "" {
			return nil
		}
	}
}

// askBatch shows several waiting writes from one client as one review.
// It returns true when they were answered here, false for "one by one".
func (t *TTY) askBatch(q *Queue, batch []*Ask) (bool, error) {
	c := t.Console
	if t.Bell {
		c.Bell()
	}
	for {
		c.Printf("%s", RenderBatch(batch))
		key, err := t.key(BatchKeys(batch)+" ", batch[0].Done())
		if errors.Is(err, errCancelled) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		now := time.Now()
		switch key {
		case 'y', 'Y':
			n := 0
			for _, a := range batch {
				if RestCovers(a.Req, a.Findings) {
					q.Answer(a, Verdict{Action: policy.Allow, Rest: true, At: now})
					n++
				}
			}
			c.Printf("  → APPROVED %d of %d by you, and the rest of this command; the others are asked one by one", n, len(batch))
			return true, nil
		case 'n', 'N':
			for _, a := range batch {
				q.Answer(a, Verdict{Action: policy.Deny, At: now})
			}
			c.Printf("  → REJECTED all %d by you", len(batch))
			return true, nil
		case 'o', 'O':
			return false, nil
		case 3: // Ctrl-C: refuse them all and stop kube-belay.
			for _, a := range batch {
				q.Answer(a, Verdict{Action: policy.Deny, Note: StopNote, By: "kube-belay", At: now})
			}
			p, _ := os.FindProcess(os.Getpid())
			_ = p.Signal(os.Interrupt)
			return true, nil
		}
	}
}

// StopNote is the note of asks refused because kube-belay was stopped.
const StopNote = "kube-belay was stopped while the request waited"

func (t *TTY) ask(a *Ask) (Verdict, error) {
	c := t.Console
	if t.Bell {
		c.Bell()
	}
	full := false
	for {
		c.Printf("%s", Render(a, full))
		key, err := t.key(Keys(a)+" ", a.Done())
		if err != nil {
			return Verdict{Action: policy.Deny}, err
		}
		switch key {
		case 'y', 'Y':
			if NeedsTypedYes(a) {
				word, err := t.line("  This has a critical finding. Type yes and Enter to approve, anything else to go back: ", a.Done())
				if err != nil {
					return Verdict{Action: policy.Deny}, err
				}
				if word != "yes" {
					c.Printf("  (not approved: you typed %q)", word)
					continue
				}
			}
			return Verdict{Action: policy.Allow, At: time.Now()}, nil
		case 'n', 'N':
			return Verdict{Action: policy.Deny, At: time.Now()}, nil
		case 'a', 'A':
			if SimilarAllowed(a) {
				return Verdict{Action: policy.Allow, Similar: true, At: time.Now()}, nil
			}
		case 'r', 'R':
			if RestAllowed(a) {
				return Verdict{Action: policy.Allow, Rest: true, At: time.Now()}, nil
			}
		case 'm', 'M':
			note, err := t.line("  note> ", a.Done())
			if err != nil {
				return Verdict{Action: policy.Deny}, err
			}
			return Verdict{Action: policy.Deny, Note: note, At: time.Now()}, nil
		case 'd', 'D':
			full = true
		case 3: // Ctrl-C in raw mode: refuse this one and stop kube-belay.
			p, _ := os.FindProcess(os.Getpid())
			_ = p.Signal(os.Interrupt)
			return Verdict{Action: policy.Deny, Note: StopNote, By: "kube-belay", At: time.Now()}, nil
		}
	}
}

// settle waits out the guard time and then throws away every key typed so
// far: the kernel's input queue is flushed, so nothing typed before the
// prompt (or while it appeared) can answer it.
func (t *TTY) settle() {
	time.Sleep(Guard)
	flushInput(int(t.In.Fd()))
}

func (t *TTY) key(prompt string, cancel <-chan struct{}) (byte, error) {
	fd := int(t.In.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return 0, fmt.Errorf("cannot read a key from the terminal: %w", err)
	}
	t.mu.Lock()
	t.restore = func() { _ = term.Restore(fd, old) }
	t.mu.Unlock()
	t.Console.setPrompt(prompt, true)
	t.settle()
	if !waitInput(fd, cancel) {
		t.Console.setPrompt("", false)
		t.Close()
		t.Console.Printf("")
		return 0, errCancelled
	}
	// Read straight from the terminal, without a buffer: the second byte of
	// a double tap must not wait in user space for the next prompt.
	buf := make([]byte, 64)
	n, err := t.In.Read(buf)
	t.Console.setPrompt("", false)
	t.Close()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	t.Console.Printf("%c", printable(buf[0]))
	return buf[0], nil
}

func printable(b byte) byte {
	if b < 0x20 || b > 0x7e {
		return ' '
	}
	return b
}

// line reads one line in the terminal's normal (cooked) mode, after the
// same guard and flush as a key.
func (t *TTY) line(prompt string, cancel <-chan struct{}) (string, error) {
	t.Console.mu.Lock()
	fmt.Fprint(t.Console.out, textsafe.Lines(prompt, false))
	t.Console.mu.Unlock()
	t.settle()
	var sb strings.Builder
	b := make([]byte, 1)
	for {
		if !waitInput(int(t.In.Fd()), cancel) {
			fmt.Fprintln(t.Console.out)
			return "", errCancelled
		}
		n, err := t.In.Read(b)
		if n == 1 {
			if b[0] == '\n' || b[0] == '\r' {
				break
			}
			sb.WriteByte(b[0])
			if sb.Len() > 4096 {
				break
			}
		}
		if err != nil {
			if sb.Len() > 0 && err == io.EOF {
				break
			}
			return "", err
		}
	}
	return strings.TrimSpace(sb.String()), nil
}

// anyRestCovered reports whether a batch has an ask a batch answer may
// cover; a batch of only high or critical asks goes one by one.
func anyRestCovered(batch []*Ask) bool {
	for _, a := range batch {
		if RestCovers(a.Req, a.Findings) {
			return true
		}
	}
	return false
}
