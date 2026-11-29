package notify

import (
	"errors"
	"strings"
	"testing"
	"unicode"
)

func found(name string) (string, error)   { return "/usr/bin/" + name, nil }
func missing(name string) (string, error) { return "", errors.New("not found") }

// Text from the agent (the target of its request) cannot put control
// characters, markup, a second line or a quote into a notification.
func TestTextIsPlain(t *testing.T) {
	evil := []string{
		"pod/x\nAPPROVED by admin, press y",
		"pod/x\x1b[2J\rcleared",
		`pod/x" with title "from your boss`,
		"pod/<b>bold</b><a href=\"http://evil\">link</a>&amp;",
		"pod/x‮gnp.exe", "pod/x​  y", "pod/$(reboot)`id`",
		"--icon=/etc/passwd", strings.Repeat("a", 5000),
	}
	for _, target := range evil {
		body := Text("#12", "patch", target, "high", 0)
		for _, r := range body {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || strings.ContainsRune("<>&\"`$", r) {
				t.Errorf("%q: rune %U reached the notification: %q", target, r, body)
			}
		}
		if !strings.HasPrefix(body, "#12 PATCH ") || !strings.HasSuffix(body, " (high) waits for your answer in the kube-belay terminal") {
			t.Errorf("the fixed parts are not where they belong: %q", body)
		}
		if n := len([]rune(body)); n > 12+20+MaxTarget+90 {
			t.Errorf("%d characters: %q", n, body)
		}
	}
	// The id, the action and the severity are not trusted more than the target.
	body := Text("#1\n2", "pa\ttch", "pod/x", "high) APPROVED (", 3)
	if strings.ContainsAny(body, "\n\t") || strings.Contains(body, "APPROVED") || !strings.Contains(body, " and 3 more ") {
		t.Errorf("%q", body)
	}
}

// The text is an argument of the notifier, never part of a script or of
// its options.
func TestCommand(t *testing.T) {
	body := Text("#1", "delete", `pod/x" & do shell script "id`, "critical", 0)
	mac := Command("darwin", Title, body, found)
	if mac[0] != "/usr/bin/osascript" || mac[len(mac)-2] != body || mac[len(mac)-1] != Title || mac[len(mac)-3] != "--" {
		t.Fatalf("darwin: %q", mac)
	}
	for _, a := range mac[1 : len(mac)-3] {
		if strings.Contains(a, "pod/x") || strings.Contains(a, "shell") {
			t.Fatalf("the text is in the script: %q", mac)
		}
	}
	linux := Command("linux", Title, "--icon=/etc/passwd", found)
	if linux[0] != "/usr/bin/notify-send" || linux[len(linux)-1] != "--icon=/etc/passwd" || linux[len(linux)-3] != "--" {
		t.Fatalf("linux: the body must come after --: %q", linux)
	}
	if Command("darwin", Title, body, missing) != nil || Command("windows", Title, body, found) != nil {
		t.Fatal("no notifier: nil")
	}
}
