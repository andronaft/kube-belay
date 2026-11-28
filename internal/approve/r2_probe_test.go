package approve

// Round-2 review (28.11.2026) regression tests for the serve console.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// R2-M1: while the person reads ask #5 (a risky write), the agent sends
// harmless writes #6-#8. Their HOLD lines were printed directly above the
// prompt, which did not say which request it answers. Now lines wait while
// a prompt is up, the key line names #5, and the lines come after the
// answer.
func TestR2HoldLineAbovePromptNamesAnotherRequest(t *testing.T) {
	var out bytes.Buffer
	c := NewConsole(&out)
	req := &classify.Request{Method: "DELETE", Verb: "delete", Resource: "persistentvolumeclaims", Name: "data-postgres-0", Namespace: "shop", Class: classify.Write}
	a := &Ask{ID: "#5", Req: req, Sim: &simulate.Simulation{}, Findings: []consequence.Finding{{ID: "KB102", Severity: consequence.Critical, Message: "the data is destroyed"}}}
	c.Hold()
	c.Block(Render(a, false))
	c.setPrompt(Keys(a)+" ", true)
	for i := 6; i < 9; i++ {
		c.Printf("08:00:0%d  write  HOLD   #%d patch configmap/feature-flags in shop", i, i)
	}
	screen := strings.ReplaceAll(out.String(), "\r\n", "\n")
	if strings.Contains(screen, "#6") {
		t.Errorf("a line about #6 is on screen while #5 is asked:\n%s", screen)
	}
	lines := strings.Split(strings.TrimRight(screen, " \n"), "\n")
	if last := lines[len(lines)-1]; !strings.Contains(last, "#5 delete persistentvolumeclaim/data-postgres-0 in shop. Approve?") {
		t.Errorf("the key line does not name the request: %q", last)
	}
	c.setPrompt("", false)
	c.Now("  → REJECTED #5 by you")
	c.Release()
	screen = strings.ReplaceAll(out.String(), "\r\n", "\n")
	if i, j := strings.Index(screen, "REJECTED #5"), strings.Index(screen, "HOLD   #6"); i < 0 || j < i {
		t.Errorf("the held lines do not follow the answer:\n%s", screen)
	}
}

// R2-H4: Printf keeps newlines only from its format string; an argument
// that carries one is shown as \n.
func TestR2PrintfArgumentsStayOnOneLine(t *testing.T) {
	var out bytes.Buffer
	c := NewConsole(&out)
	c.Printf("  %s %v %d", "a\nRule: fake", consequence.Severity("x\ny"), 3)
	if got := out.String(); got != `  a\nRule: fake x\ny 3`+"\n" {
		t.Errorf("%q", got)
	}
}
