package approve

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/andronaft/kube-belay/internal/policy"
)

// Console serialises output to the serve terminal, so request lines do not
// tear the approval prompt apart.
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
	s := fmt.Sprintf(format, args...)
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

func (c *Console) write(s string) {
	if c.raw {
		s = strings.ReplaceAll(s, "\n", "\r\n")
	}
	fmt.Fprint(c.out, s)
}

func (c *Console) setPrompt(p string, raw bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prompt, c.raw = p, raw
	if p != "" {
		c.write(p)
	}
}

// TTY is the v0.1 frontend: it reads single keys from the terminal that
// runs `kube-belay serve`. That terminal belongs to the person; the agent
// runs somewhere else and has no way to type into it short of injecting
// keystrokes into another window.
type TTY struct {
	In      *os.File
	Console *Console
	Bell    bool

	mu      sync.Mutex
	restore func()
	reader  *bufio.Reader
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

// Run answers asks until ctx ends.
func (t *TTY) Run(ctx context.Context, q *Queue) error {
	t.reader = bufio.NewReader(t.In)
	for {
		a, err := q.Next(ctx)
		if err != nil {
			return err
		}
		v, err := t.ask(a)
		if err != nil {
			return err
		}
		q.Answer(a, v)
		c := t.Console
		switch {
		case v.Action == policy.Allow && v.Similar:
			c.Printf("  → APPROVED %s by you, and similar requests for 10 minutes", a.ID)
		case v.Action == policy.Allow:
			c.Printf("  → APPROVED %s by you", a.ID)
		case v.Note != "":
			c.Printf("  → REJECTED %s by you: %q", a.ID, v.Note)
		default:
			c.Printf("  → REJECTED %s by you", a.ID)
		}
		if a.Detached() && v.Action == policy.Allow {
			c.Printf("    The agent stopped waiting before you answered. Your yes is kept for 15 minutes: the exact same request goes through once, if the object has not changed.")
		}
	}
}

func (t *TTY) ask(a *Ask) (Verdict, error) {
	c := t.Console
	bell := ""
	if t.Bell {
		bell = "\a"
	}
	full := false
	for {
		c.Printf("%s%s", bell, Render(a, full))
		bell = ""
		key, err := t.key(Keys(a) + " ")
		if err != nil {
			return Verdict{Action: policy.Deny}, err
		}
		switch key {
		case 'y', 'Y':
			return Verdict{Action: policy.Allow, At: time.Now()}, nil
		case 'n', 'N':
			return Verdict{Action: policy.Deny, At: time.Now()}, nil
		case 'a', 'A':
			if SimilarAllowed(a) {
				return Verdict{Action: policy.Allow, Similar: true, At: time.Now()}, nil
			}
		case 'm', 'M':
			note, err := t.line("  note> ")
			if err != nil {
				return Verdict{Action: policy.Deny}, err
			}
			return Verdict{Action: policy.Deny, Note: note, At: time.Now()}, nil
		case 'd', 'D':
			full = true
		case 3: // Ctrl-C in raw mode: refuse this one and stop kube-belay.
			p, _ := os.FindProcess(os.Getpid())
			_ = p.Signal(os.Interrupt)
			return Verdict{Action: policy.Deny, Note: "kube-belay was stopped"}, nil
		}
	}
}

func (t *TTY) key(prompt string) (byte, error) {
	fd := int(t.In.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return 0, fmt.Errorf("cannot read a key from the terminal: %w", err)
	}
	t.mu.Lock()
	t.restore = func() { _ = term.Restore(fd, old) }
	t.mu.Unlock()
	t.Console.setPrompt(prompt, true)
	b, err := t.reader.ReadByte()
	t.Console.setPrompt("", false)
	t.Close()
	t.Console.Printf("%c", printable(b))
	return b, err
}

func printable(b byte) byte {
	if b < 0x20 || b > 0x7e {
		return ' '
	}
	return b
}

func (t *TTY) line(prompt string) (string, error) {
	t.Console.mu.Lock()
	fmt.Fprint(t.Console.out, prompt)
	t.Console.mu.Unlock()
	s, err := t.reader.ReadString('\n')
	return strings.TrimSpace(s), err
}
