package cli

import (
	"fmt"
	"strings"

	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// quoted puts a word of the command (or text from the cluster or this
// machine) in visible quotes in preview's refusals, defused (a
// "kube-belay" in it is written kube_belay(quoted), as in the API server's
// messages) and cut, so that it cannot read as kube-belay's own words.
// Every character outside printable ASCII (but → and …) is shown as
// \u{XXXX}: look-alike quotes cannot seem to end the quote and look-alike
// spellings read as what they are. (From the review of a Claude Code hook
// over preview, rounds 3 to 5; the hook itself is not shipped, see
// docs/design.md.)
func quoted(s string, n int) string {
	s = textsafe.Defuse(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0x20 && r < 0x7f, r == '→', r == '…':
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, "\\u{%04X}", r)
		}
	}
	return "“" + safeLine(b.String(), n) + "”"
}

// safeLine is text on one line, every control, bidi and invisible
// character shown as an escape (textsafe), angle brackets replaced, cut to
// n runes.
func safeLine(s string, n int) string {
	s = consequence.SafeText(s, n)
	return strings.NewReplacer("<", "‹", ">", "›").Replace(s)
}

// childBase are the variables the client's version probe keeps (it gets
// no other: a variable such as BASH_ENV or DYLD_INSERT_LIBRARIES would run
// code in it).
var childBase = []string{"HOME", "USER", "LOGNAME", "LANG", "LC_*", "TZ", "TERM", "TMPDIR"}

func matchVar(name string, list []string) bool {
	for _, p := range list {
		if pre, ok := strings.CutSuffix(p, "*"); ok && strings.HasPrefix(name, pre) || name == p {
			return true
		}
	}
	return false
}

// allowEnv keeps from environ the variables in the lists.
func allowEnv(environ []string, lists ...[]string) []string {
	var out []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		for _, l := range lists {
			if matchVar(name, l) {
				out = append(out, kv)
				break
			}
		}
	}
	return out
}
