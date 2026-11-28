package envtest

import (
	"regexp"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
)

func renderAsk(a *approve.Ask) string { return approve.Render(a, false) + approve.Keys(a) }

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func stripANSI(s string) string { return ansi.ReplaceAllString(s, "") }

func auditVerify(dir string) (int, string, string, error) {
	files, err := audit.Files(dir)
	if err != nil {
		return 0, "", "", err
	}
	n, anchor, p, err := audit.Verify(files)
	if p != nil {
		return n, anchor, p.Error(), err
	}
	return n, anchor, "", err
}
