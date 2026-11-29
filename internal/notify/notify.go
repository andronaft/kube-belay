// Package notify shows a desktop notification when a request waits for the
// person (serve --notify): the approval prompt is in another terminal
// window, and until now a terminal bell was the only signal.
//
// What a notification says comes partly from the agent (the name of the
// object in its request), so the text is built here from a fixed sentence
// and a few short fields, with control characters made visible, and it is
// handed to the notifier as an argument: never through a shell, never
// pasted into a script, never as markup.
package notify

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Title of every notification.
const Title = "kube-belay"

// MaxTarget is how many characters of the request's target are shown.
const MaxTarget = 80

// Timeout is how long the notifier may run.
const Timeout = 3 * time.Second

// Text is the body of the notification for one waiting request (or for
// several from one client, when more > 0). id, action and target are made
// visible and cut; severity is one of kube-belay's own words or "".
func Text(id, action, target, severity string, more int) string {
	var b strings.Builder
	b.WriteString(clean(id, 12) + " " + strings.ToUpper(clean(action, 20)) + " " + clean(target, MaxTarget))
	if more > 0 {
		b.WriteString(" and " + itoa(more) + " more")
	}
	switch severity {
	case "critical", "high", "warn":
		b.WriteString(" (" + severity + ")")
	}
	b.WriteString(" waits for your answer in the kube-belay terminal")
	return b.String()
}

// clean makes control, bidi and zero-width characters visible, cuts the
// text, and keeps it on one line of plain characters: quotes, backslashes
// and angle brackets become harmless look-alikes' ASCII stand-ins, so the
// text means the same to every notifier.
func clean(s string, n int) string {
	s = textsafe.Cut(s, n)
	return strings.Map(func(r rune) rune {
		switch r {
		case '<', '>', '&', '"', '`', '$':
			return '_'
		}
		return r
	}, s)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}

// appleScript shows a notification from its two arguments. The text is
// never part of the script.
var appleScript = []string{
	"-e", "on run argv",
	"-e", "display notification (item 1 of argv) with title (item 2 of argv)",
	"-e", "end run",
	"--",
}

// Command is the notifier's program and arguments for this platform, with
// body and title as plain arguments (nil when the platform has none).
// look finds a program on PATH (exec.LookPath).
func Command(goos, title, body string, look func(string) (string, error)) []string {
	switch goos {
	case "darwin":
		if p, err := look("osascript"); err == nil {
			return append(append([]string{p}, appleScript...), body, title)
		}
	case "linux", "freebsd", "openbsd", "netbsd":
		if p, err := look("notify-send"); err == nil {
			// "--" ends the options: a body that starts with "-" is text.
			return []string{p, "--app-name=" + Title, "--", title, body}
		}
	}
	return nil
}

// ErrUnavailable means this machine has no notifier kube-belay knows.
var ErrUnavailable = errors.New("no desktop notifier found (macOS: osascript; Linux: notify-send)")

// Notifier names the program Send would run ("" and ErrUnavailable when
// there is none).
func Notifier() (string, error) {
	cmd := Command(runtime.GOOS, Title, "", exec.LookPath)
	if cmd == nil {
		return "", ErrUnavailable
	}
	return cmd[0], nil
}

// Send shows a notification. It never blocks longer than Timeout.
func Send(body string) error {
	cmd := Command(runtime.GOOS, Title, body, exec.LookPath)
	if cmd == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	return exec.CommandContext(ctx, cmd[0], cmd[1:]...).Run()
}
