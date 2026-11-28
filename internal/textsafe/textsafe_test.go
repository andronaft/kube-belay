package textsafe

import (
	"strings"
	"testing"
)

func TestVisible(t *testing.T) {
	cases := map[string]string{
		"plain name":             "plain name",
		"Ünïcödé ✓ ─":            "Ünïcödé ✓ ─",
		"evil\x1b[2K\r  fake":    `evil\x1b[2K\r  fake`,
		"a\nb\tc":                `a\nb\tc`,
		"a\u202ebc":              `a\u202ebc`,
		"zero\u200bwidth\u2066x": `zero\u200bwidth\u2066x`,
		"line\u2028sep":          `line\u2028sep`,
		"c1\u009bcsi":            `c1\x9bcsi`,
		"del\x7f":                `del\x7f`,
		"bad\xffutf8":            `bad\xffutf8`,
		"bom\ufeff":              `bom\ufeff`,
		"literal � replacement":  "literal � replacement",
	}
	for in, want := range cases {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Lines("a\nb\x1b\tc", true); got != "a\nb\\x1b\tc" {
		t.Errorf("Lines: %q", got)
	}
	if got := Lines("a\tb", false); got != `a\tb` {
		t.Errorf("Lines without tabs: %q", got)
	}
	if got := Cut("abcdef\x1b", 3); got != "abc…" {
		t.Errorf("Cut: %q", got)
	}
}

func TestWriterKeepsSplitRunes(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	in := "ok ✓ \x1b[31mred\u202e"
	for i := 0; i < len(in); i++ {
		w.Write([]byte{in[i]}) // one byte at a time splits every rune
	}
	w.Flush()
	if got, want := b.String(), `ok ✓ \x1b[31mred\u202e`; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}
