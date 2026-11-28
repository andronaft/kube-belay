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

// TestR2InvisibleCharacters is R2-M4 of the round-2 review: characters that
// show as nothing or as a blank reached the terminal unchanged, so
// "cluster-admin" + a Hangul filler looked like cluster-admin, and tag
// characters carried a hidden ASCII string.
func TestR2InvisibleCharacters(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"Hangul filler U+3164", "cluster-admin\u3164", `cluster-admin\u3164`},
		{"Hangul choseong filler U+115F", "a\u115fb", `a\u115fb`},
		{"Hangul jungseong filler U+1160", "a\u1160b", `a\u1160b`},
		{"halfwidth Hangul filler U+FFA0", "a\uffa0b", `a\uffa0b`},
		{"soft hyphen U+00AD", "a\u00adb", `a\xadb`},
		{"combining grapheme joiner U+034F", "a\u034fb", `a\u034fb`},
		{"invisible times U+2062", "a\u2062b", `a\u2062b`},
		{"word joiner U+2060", "a\u2060b", `a\u2060b`},
		{"tag characters", "web\U000E0041\U000E0050", `web\U000e0041\U000e0050`},
		{"variation selector U+FE0F", "a\ufe0fb", `a\ufe0fb`},
		{"interlinear annotation U+FFF9", "a\ufff9b", `a\ufff9b`},
		{"no-break space U+00A0", "admin\u00a0", `admin\xa0`},
		{"ideographic space U+3000", "a\u3000b", `a\u3000b`},
		{"braille blank U+2800", "a\u2800b", `a\u2800b`},
		{"Arabic letter mark U+061C", "a\u061cb", `a\u061cb`},
	} {
		if got := Visible(c.in); got != c.want {
			t.Errorf("%s: Visible(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	// Ordinary text in other scripts stays as it is.
	for _, ok := range []string{"Привіт", "日本語", "한국어", "café", "naïve", "✓ ─ → …", "emoji 🙂"} {
		if got := Visible(ok); got != ok {
			t.Errorf("Visible(%q) = %q, want it unchanged", ok, got)
		}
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
