package approve

import (
	"bytes"
	"strings"
	"testing"
)

// Review round 2 of quiet mode (F6): while a prompt is open, a loud line
// (!!!) is never dropped, and dropped QUIET lines are counted.
func TestHeldConsoleKeepsLoudLines(t *testing.T) {
	var b bytes.Buffer
	c := NewConsole(&b)
	c.Hold()
	for i := 0; i < MaxWaitingLines+5; i++ {
		c.Printf("10:42:07  write  QUIET  #%d patch deployment/web in shop: annotation note (quiet write %d this session)", i, i)
	}
	c.Printf("10:42:08  !!!    #999 patch deployment/web in shop passed quietly, but the API server STORED SOMETHING ELSE")
	c.Release()
	out := b.String()
	if !strings.Contains(out, "#999") || !strings.Contains(out, "5 write(s) passed quietly while you answered") {
		t.Fatalf("tail: %q", out[len(out)-400:])
	}
}
