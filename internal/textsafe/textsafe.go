// Package textsafe makes text from the cluster or the agent safe to show in
// a terminal. Object names, label keys, paths and messages can carry
// control characters (ESC sequences that move the cursor, erase lines or
// hide text), bidirectional overrides that reorder what the eye reads, and
// characters that show as nothing or as a blank: zero-width and other
// format characters, Hangul fillers, Unicode tag characters (which can
// carry a whole hidden ASCII string), variation selectors, and spaces that
// are not the ASCII space. The API server accepts many of them in names,
// label values and keys of free-form fields.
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
	"unicode"
	"unicode/utf8"
)

// suspicious reports whether r must be shown as an escape.
func suspicious(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0: // C0, DEL, C1
		return true
	case r < 0x80:
		return false
	case unicode.Is(unicode.Cf, r): // format: soft hyphen, zero-width, bidi, invisible operators, tags, U+FFF9-FFFB
		return true
	case unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r): // Hangul fillers U+115F U+1160 U+3164 U+FFA0, U+034F, …
		return true
	case unicode.Is(unicode.Variation_Selector, r): // U+FE00-FE0F, U+E0100-E01EF, Mongolian FVS
		return true
	case unicode.Is(unicode.Zs, r), r == 0x2028, r == 0x2029: // spaces other than U+0020, line and paragraph separators
		return true
	case r >= 0xe0000 && r <= 0xe0fff: // tag characters and the rest of plane 14
		return true
	case r == 0x2800, r == 0x180e, r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0: // braille blank, Mongolian vowel separator, Hangul fillers
		return true
	case r >= 0xfff0 && r <= 0xfffb: // specials (U+FFFC and U+FFFD are visible)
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
		switch {
		case r < 0x100:
			fmt.Fprintf(b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			fmt.Fprintf(b, `\U%08x`, r)
		}
	}
}

// Visible returns s on one line with every control, bidi, format and
// invisible character (and every invalid UTF-8 byte) shown as an escape.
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

// Defuse breaks every "kube-belay" (any case) in text that comes from the
// cluster, so a webhook's warning or an object's content cannot read as
// kube-belay's own voice to an agent (R3-L2 of the round-3 review).
func Defuse(text string) string {
	var b strings.Builder
	low := strings.ToLower(text)
	for {
		i := strings.Index(low, "kube-belay")
		if i < 0 || len(low) != len(text) {
			if i >= 0 { // ToLower changed the length: replace on the original
				return strings.NewReplacer("kube-belay", "kube_belay(quoted)", "Kube-Belay", "kube_belay(quoted)", "KUBE-BELAY", "kube_belay(quoted)").Replace(b.String() + text)
			}
			b.WriteString(text)
			return b.String()
		}
		b.WriteString(text[:i] + "kube_belay(quoted)")
		text, low = text[i+len("kube-belay"):], low[i+len("kube-belay"):]
	}
}
