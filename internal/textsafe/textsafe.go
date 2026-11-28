// Package textsafe makes text from the cluster or the agent safe to show in
// a terminal. Object names, label keys, paths and messages can carry
// control characters (ESC sequences that move the cursor, erase lines or
// hide text), bidirectional overrides that reorder what the eye reads, and
// zero-width characters. The API server accepts many of them in names.
//
// Nothing is removed silently: each such character is shown as a visible
// escape (\x1b, \n, \u202e), so a person sees that something odd is there.
// Every string kube-belay prints goes through this package: the serve
// console sanitises all of its formatted output, and the other commands
// write through NewWriter.
package textsafe

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// suspicious reports whether r must be shown as an escape.
func suspicious(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0: // C0, DEL, C1
		return true
	case r >= 0x200b && r <= 0x200f: // zero-width space/joiners, LRM, RLM
		return true
	case r >= 0x202a && r <= 0x202e: // bidi embeddings and overrides
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	case r == 0x2028, r == 0x2029, r == 0xfeff, r == 0x061c, r == 0x180e, r == 0x2060:
		return true
	}
	return false
}

func escape(b *strings.Builder, r rune) {
	switch r {
	case '\n':
		b.WriteString(`\n`)
	case '\r':
		b.WriteString(`\r`)
	case '\t':
		b.WriteString(`\t`)
	default:
		if r < 0x100 {
			fmt.Fprintf(b, `\x%02x`, r)
		} else {
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
}

// Visible returns s on one line with every control, bidi and zero-width
// character (and every invalid UTF-8 byte) shown as an escape.
func Visible(s string) string { return clean(s, false, false) }

// Lines is Visible but keeps newlines (and, with tabs, tab characters):
// for multi-line output kube-belay formats itself.
func Lines(s string, tabs bool) string { return clean(s, true, tabs) }

func clean(s string, keepNL, keepTab bool) string {
	ok := true
	for i, r := range s {
		if suspicious(r) || r == utf8.RuneError && !validAt(s, i) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n' && keepNL, r == '\t' && keepTab:
			b.WriteRune(r)
		case suspicious(r):
			escape(&b, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func validAt(s string, i int) bool {
	r, size := utf8.DecodeRuneInString(s[i:])
	return !(r == utf8.RuneError && size <= 1)
}

// Cut is Visible, cut to n runes with "…" when longer.
func Cut(s string, n int) string {
	v := Visible(s)
	if utf8.RuneCountInString(v) <= n {
		return v
	}
	r := []rune(v)
	return string(r[:n]) + "…"
}

// Writer sanitises everything written through it (newlines and tabs are
// kept). A UTF-8 sequence split across two writes is held back until it is
// complete.
type Writer struct {
	w    io.Writer
	tail []byte
}

// NewWriter wraps w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write implements io.Writer.
func (s *Writer) Write(p []byte) (int, error) {
	buf := append(s.tail, p...)
	s.tail = nil
	// Hold back an incomplete rune at the end.
	cut := len(buf)
	for i := len(buf) - 1; i >= 0 && i >= len(buf)-utf8.UTFMax; i-- {
		if utf8.RuneStart(buf[i]) {
			if !utf8.FullRune(buf[i:]) {
				cut = i
			}
			break
		}
	}
	s.tail = append([]byte(nil), buf[cut:]...)
	if _, err := io.WriteString(s.w, Lines(string(buf[:cut]), true)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes a held-back partial rune (as escapes).
func (s *Writer) Flush() error {
	if len(s.tail) == 0 {
		return nil
	}
	t := s.tail
	s.tail = nil
	_, err := io.WriteString(s.w, Lines(string(t), true))
	return err
}
