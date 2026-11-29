package approve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Console serialises output to the serve terminal, so request lines do not
// tear the approval prompt apart. Everything it prints is sanitised
// (textsafe): text from the cluster or the agent reaches the terminal only
// with its control, bidi and invisible characters made visible, whatever
// path it took to get here (H2 of the round-1 review). Printf makes each
// string argument one line (textsafe.Visible) before formatting, so only
// kube-belay's own format string can start a new line (R2-H4 of the
// round-2 review).
//
// While a person answers a prompt the console is held: lines about other
// requests wait and are printed after the answer, so the last lines above
// "Approve?" are always the box of the request it answers (R2-M1).
type Console struct {
	mu      sync.Mutex
	out     io.Writer
	raw     bool
	prompt  string
	held    bool
	waiting []string
	dropped int
}

// MaxWaitingLines is how many lines a held console keeps for after the
// answer; the rest are counted (the log has every request).
const MaxWaitingLines = 200

// NewConsole writes to out.
func NewConsole(out io.Writer) *Console { return &Console{out: out} }

// visibleArgs turns every string-like argument into one visible line.
func visibleArgs(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case error:
			out[i] = textsafe.Visible(v.Error())
		case fmt.Stringer:
			out[i] = textsafe.Visible(v.String())
		default:
			if rv := reflect.ValueOf(a); rv.IsValid() && rv.Kind() == reflect.String {
				out[i] = textsafe.Visible(rv.String())
			} else {
				out[i] = a
			}
		}
	}
	return out
}

func format(f string, args []any) string {
	s := textsafe.Lines(fmt.Sprintf(f, visibleArgs(args)...), false)
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

// Printf prints one line (more only where the format string has newlines).
// While the console is held, it waits until Release.
func (c *Console) Printf(f string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := format(f, args)
	if c.held {
		// A loud line (!!!: a policy file that changed, a change made
		// around kube-belay) is never dropped.
		if len(c.waiting) >= MaxWaitingLines && !strings.Contains(s, "  !!!  ") {
			c.dropped++
			return
		}
		c.waiting = append(c.waiting, s)
		return
	}
	c.emit(s)
}

// Now prints a line at once, even while the console is held: the answer to
// the request on screen, or news about it. The prompt is drawn again under
// it.
func (c *Console) Now(f string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emit(format(f, args))
}

// Block prints multi-line text kube-belay built itself (an approval box) at
// once; each line is sanitised, newlines are kept.
func (c *Console) Block(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s = textsafe.Lines(s, false)
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	c.emit(s)
}

// emit writes s; with a prompt on screen it goes on a new line and the
// prompt is drawn again below it (once: nothing is redrawn above).
func (c *Console) emit(s string) {
	if c.prompt != "" {
		c.write("\n")
	}
	c.write(s)
	if c.prompt != "" {
		c.write(c.prompt)
	}
}

// Hold makes Printf wait until Release.
func (c *Console) Hold() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held = true
}

// Release prints what waited while the console was held.
func (c *Console) Release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held = false
	for _, s := range c.waiting {
		c.emit(s)
	}
	if c.dropped > 0 {
		c.emit(fmt.Sprintf("  (and %d more lines while you answered; `kube-belay log` has every request)\n", c.dropped))
	}
	c.waiting, c.dropped = nil, 0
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
	// Notify, when set, is called with the first request of every prompt
	// and how many more are in it (serve --notify shows a desktop
	// notification). It must not block.
	Notify func(first *Ask, more int)

	mu      sync.Mutex
	restore func()
	// explained is set once [r] was explained in full; later prompts show
	// one short line (the round-2 real-agent run: two long help lines on
	// every prompt).
	explained bool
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

// inputState is what waitInput saw.
type inputState int

const (
	inputReady   inputState = iota // a key can be read
	inputStopped                   // the ask was withdrawn
	inputNews                      // news about the ask on screen
)

// errCancelled is returned when the ask on screen is withdrawn.
var errCancelled = errors.New("the agent stopped waiting")

// Run answers asks until ctx ends.
func (t *TTY) Run(ctx context.Context, q *Queue) error {
	for {
		a, err := q.Next(ctx)
		if err != nil {
			return err
		}
		t.Console.Hold()
		stop, err := t.answer(q, a)
		t.Console.Release()
		if err != nil || stop {
			return err
		}
	}
}

// answer shows one ask (or the batch it belongs to) and records the
// answer. stop is set when kube-belay is being stopped.
func (t *TTY) answer(q *Queue, a *Ask) (stop bool, err error) {
	c := t.Console
	if batch := q.Batch(a); len(batch) > 1 && anyRestCovered(batch) {
		done, err := t.askBatch(q, batch)
		if err != nil || done {
			return false, err
		}
	}
	v, err := t.ask(a)
	if errors.Is(err, errCancelled) {
		c.Now("  → CLOSED %s: the agent stopped waiting (its command was cancelled or timed out). Nothing was sent.", a.ID)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	q.Answer(a, v)
	switch {
	case v.By != "":
		c.Now("  → REJECTED %s: %s", a.ID, v.Note)
	case v.Action == policy.Allow && v.Rest:
		c.Now("  → APPROVED %s by you, and up to %d more plain creates in %s from this connection ([r])", a.ID, RestMaxCount, consequence.SafeText(a.Req.Namespace, 63))
	case v.Action == policy.Allow:
		c.Now("  → APPROVED %s by you", a.ID)
	case v.Pause:
		c.Now("  → REJECTED %s by you, and the agent is PAUSED for %s: requests that would ask you are refused until then", a.ID, PauseFor)
	case v.Note != "":
		c.Now("  → REJECTED %s by you: %q", a.ID, v.Note)
	default:
		c.Now("  → REJECTED %s by you", a.ID)
	}
	if a.Detached() && v.Action == policy.Allow {
		c.Now("    The agent stopped waiting before you answered. Your yes is kept for 15 minutes: the exact same request goes through once, if it still does the same.")
	}
	return v.By != "", nil
}

// askBatch shows several waiting writes from one client as one review.
// It returns true when they were answered here, false for "one by one".
func (t *TTY) askBatch(q *Queue, batch []*Ask) (bool, error) {
	c := t.Console
	if t.Bell {
		c.Bell()
	}
	if t.Notify != nil {
		t.Notify(batch[0], len(batch)-1)
	}
	for {
		c.Block(RenderBatch(batch))
		key, err := t.key(BatchKeys(batch)+" ", batch[0].Done(), nil)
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
				if RestCovers(a.Req, a.Sim, a.Findings) {
					q.Answer(a, Verdict{Action: policy.Allow, Rest: true, At: now})
					c.Now("  → APPROVED %s by you: %s %s", a.ID, a.Req.Action(), consequence.SafeText(a.Req.Target(), 100))
					n++
				}
			}
			c.Now("  → APPROVED %d of %d by you, and up to %d more plain creates from this connection; the others are asked one by one", n, len(batch), RestMaxCount)
			return true, nil
		case 'n', 'N':
			for _, a := range batch {
				q.Answer(a, Verdict{Action: policy.Deny, At: now})
			}
			c.Now("  → REJECTED all %d by you", len(batch))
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
	if t.Notify != nil {
		t.Notify(a, 0)
	}
	full := false
	help := KeyHelp(a, !t.explained)
	t.explained = t.explained || RestAllowed(a)
	for {
		box := Render(a, full)
		for _, h := range help {
			box += "  (" + h + ")\n"
		}
		c.Block(box)
		key, err := t.key(Keys(a)+" ", a.Done(), a.nudge)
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
					c.Now("  (not approved: you typed %q)", word)
					continue
				}
			}
			return Verdict{Action: policy.Allow, At: time.Now()}, nil
		case 'n', 'N':
			return Verdict{Action: policy.Deny, At: time.Now()}, nil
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
		case 'p', 'P':
			if a.Flood > 0 {
				return Verdict{Action: policy.Deny, Pause: true, Note: "paused after many asks", At: time.Now()}, nil
			}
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

// key reads one key. nudge (may be nil) says the request on screen stopped
// waiting: that is said once, under the prompt.
func (t *TTY) key(prompt string, cancel <-chan struct{}, nudge <-chan string) (byte, error) {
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
	for {
		in := waitInput(fd, cancel, nudge)
		if in == inputNews {
			select {
			case news := <-nudge:
				t.Console.Now("%s", news)
			default:
			}
			continue
		}
		if in == inputStopped {
			t.Console.setPrompt("", false)
			t.Close()
			t.Console.Now("")
			return 0, errCancelled
		}
		break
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
	t.Console.Now("%c", printable(buf[0]))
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
		if waitInput(int(t.In.Fd()), cancel, nil) == inputStopped {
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
		if RestCovers(a.Req, a.Sim, a.Findings) {
			return true
		}
	}
	return false
}
