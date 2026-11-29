package approve

import (
	"bytes"
	"strings"
	"testing"
)

// While a prompt is open, other lines wait (200 at most, the rest are
// counted); a loud line (!!!) is never dropped.
func TestHeldConsoleKeepsLoudLines(t *testing.T) {
	var b bytes.Buffer
	c := NewConsole(&b)
	c.Hold()
	for i := 0; i < MaxWaitingLines+5; i++ {
		c.Printf("10:42:07  read   #%d pass", i)
	}
	c.Printf("10:42:08  !!!    namespace demo was deleted NOT through kube-belay")
	c.Release()
	out := b.String()
	if !strings.Contains(out, "NOT through kube-belay") || !strings.Contains(out, "and 5 more lines") {
		t.Fatalf("tail: %q", out[len(out)-300:])
	}
}
