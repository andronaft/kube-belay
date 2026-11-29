package envtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Wave 2: a real `helm upgrade` whose new chart adds an object. The record
// it creates is asked, and names what it adds compared with the stored
// revision; an upgrade that adds nothing is not asked for its record
// (TestR2HelmPromptCounts).
func TestW2HelmUpgradeThatAddsAnObject(t *testing.T) {
	e := need(t)
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	ns := e.namespace(t, "w2-helm")
	chart := filepath.Join(t.TempDir(), "app")
	os.MkdirAll(filepath.Join(chart, "templates"), 0o755)
	os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("apiVersion: v2\nname: app\nversion: 0.1.0\n"), 0o644)
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-NAME\ndata: {a: {{ .Values.a | quote }}}\n"
	os.WriteFile(filepath.Join(chart, "templates", "cm.yaml"), []byte(strings.ReplaceAll(cm, "NAME", "cm")), 0o644)
	os.WriteFile(filepath.Join(chart, "values.yaml"), []byte("a: b\n"), 0o644)
	if _, out, err := e.helmRun(t, false, "install", "rel", chart, "-n", ns); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}

	// Values change, the objects are the same: the record is not asked.
	asked, out, err := e.helmRun(t, false, "upgrade", "rel", chart, "-n", ns, "--set", "a=c")
	if err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	for _, a := range asked {
		if strings.Contains(a, "secret/sh.helm.release.v1.") && !strings.HasPrefix(a, "list ") && !strings.HasPrefix(a, "get ") {
			t.Errorf("an upgrade with the same objects asked for its record: %s", a)
		}
	}
	t.Logf("upgrade with the same objects: %d prompt(s): %q", len(asked), asked)

	// The chart gains a ConfigMap: the record that says so is asked.
	os.WriteFile(filepath.Join(chart, "templates", "extra.yaml"), []byte(strings.ReplaceAll(cm, "NAME", "extra")), 0o644)
	asked, out, err = e.helmRun(t, false, "upgrade", "rel", chart, "-n", ns)
	if err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	t.Logf("upgrade that adds an object: %d prompt(s): %q", len(asked), asked)
	found := false
	for _, a := range asked {
		if strings.HasPrefix(a, "create secret/sh.helm.release.v1.rel.v3") {
			found = true
			if !strings.Contains(a, "compared with revision 2 it adds 1 object(s): ConfigMap rel-extra") {
				t.Errorf("the record's box does not name what the upgrade adds: %s", a)
			}
		}
	}
	if !found {
		t.Errorf("the record of an upgrade that adds an object was not asked: %q", asked)
	}
}
