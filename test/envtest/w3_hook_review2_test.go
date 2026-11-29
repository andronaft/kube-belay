package envtest

// Wave 3, review of the hook, round 2: the reviewer's proven holes (N1 "--"
// as a flag's value, N2 a chart reading files into the reason, N3 a chart
// fetching a host) as regression tests, plus what the hook still previews
// of Helm (uninstall, rollback) and what -f may name.

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/cli"
)

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// N1: "--" as a flag's value. A kubectl folder that holds a vi too, as
// /opt/homebrew/bin does; the vi would leave a marker with the object.
func TestW3Review2DashDashValue(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r2-dd")
	e.setup(t, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1","namespace":"`+ns+`"},"data":{"a":"b"}}`, "apply", "-f", "-")
	bin, _ := filepath.EvalSymlinks(t.TempDir())
	marker := filepath.Join(t.TempDir(), "VI-RAN")
	if err := os.Symlink(filepath.Join(assetDir, "kubectl"), filepath.Join(bin, "kubectl")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "vi"), []byte("#!/bin/sh\necho \"vi ran: $*\" >> "+marker+"\ncat \"$1\" >> "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	for _, c := range []string{
		"kubectl apply --field-manager -- edit-last-applied configmap/cm1 -n " + ns,
		"kubectl apply -n " + ns + " --template -- edit-last-applied configmap/cm1",
		"kubectl create --template -- token default -n " + ns,
		"kubectl -n " + ns + " apply -f x -- edit-last-applied configmap/cm1",
	} {
		decision, reason, reqs := e.hookIn(t, proj, c)
		if decision != "ask" || !strings.Contains(reason, "did not preview") || len(reqs) != 0 {
			t.Errorf("hook %q: %q, %d request(s)\n%s", c, decision, len(reqs), reason)
		}
		var out, errb bytes.Buffer
		if code := cli.Main(append([]string{"preview", "--kubeconfig", e.adminKubeconfig(t), "--"}, strings.Fields(c)...), &out, &errb); code != 2 {
			t.Errorf("preview %q: exit %d\n%s%s", c, code, out.String(), errb.String())
		}
	}
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("the editor ran:\n%s", b)
	}
	// Control: the same vi, run the way kubectl runs an editor, leaves the marker.
	if err := exec.Command(filepath.Join(bin, "vi"), "/dev/null").Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the marker check proves nothing")
	}
}

// N2, N3: no chart is rendered in the hook: a chart that reads a local file
// and the person's kubeconfig into image names, one whose
// values.schema.json $ref names a host, one that looks a host up. The
// hook asks "did not preview", sends nothing and fetches nothing; preview
// refuses --enable-dns.
func TestW3Review2NoChartInTheHook(t *testing.T) {
	e := need(t)
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	ns := e.namespace(t, "w3-r2-chart")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"type":"object"}`))
	}))
	defer srv.Close()
	secret := filepath.Join(t.TempDir(), "id_rsa")
	if err := os.WriteFile(secret, []byte("LOCALSECRET-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	writeTree(t, proj, map[string]string{
		"ch/Chart.yaml":         "apiVersion: v2\nname: ch\nversion: 0.1.0\n",
		"ch/templates/d.yaml":   "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {leak: \"{{ .Values.leak | b32enc }}\"}\n",
		"sc/Chart.yaml":         "apiVersion: v2\nname: sc\nversion: 0.1.0\n",
		"sc/values.schema.json": `{"$schema":"https://json-schema.org/draft/2020-12/schema","$ref":"` + srv.URL + `/leak-AGENTDATA"}`,
		"sc/templates/cm.yaml":  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata: {a: b}\n",
		"dn/Chart.yaml":         "apiVersion: v2\nname: dn\nversion: 0.1.0\n",
		"dn/templates/cm.yaml":  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: d}\ndata: {a: \"{{ getHostByName \"localhost\" }}\"}\n",
	})
	t.Setenv("PATH", assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, c := range []string{
		"helm install r ./ch -n " + ns + " --set-file leak=" + secret + " -f " + e.adminKubeconfig(t),
		"helm upgrade --install r ./ch -n " + ns,
		"helm install s ./sc -n " + ns,
		"helm install d ./dn -n " + ns,
		"helm test r -n " + ns,
	} {
		decision, reason, reqs := e.hookIn(t, proj, c)
		if decision != "ask" || !strings.Contains(reason, "rendering a chart runs its templates") || len(reqs) != 0 {
			t.Errorf("%q: %q, %d request(s)\n%s", c, decision, len(reqs), reason)
		}
		if strings.Contains(reason, "LOCALSECRET") {
			t.Errorf("%q: the file reached the reason", c)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the schema's $ref was fetched %d time(s)", n)
	}
	var out, errb bytes.Buffer
	if code := cli.Main([]string{"preview", "--kubeconfig", e.adminKubeconfig(t), "--", "helm", "install", "d", filepath.Join(proj, "dn"), "-n", ns, "--enable-dns"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "--enable-dns is not allowed") {
		t.Errorf("preview --enable-dns: exit %d %s", code, errb.String())
	}
}

// What the hook still previews of Helm: uninstall and rollback of a real
// release. They ask with the findings, and the release stays.
func TestW3Review2HelmUninstallAndRollback(t *testing.T) {
	e := need(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	ns := e.namespace(t, "w3-r2-helm")
	chart := filepath.Join(t.TempDir(), "web")
	writeTree(t, chart, map[string]string{
		"Chart.yaml":         "apiVersion: v2\nname: web\nversion: 0.1.0\n",
		"templates/cm.yaml":  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: web}\ndata: {v: \"{{ .Values.v }}\"}\n",
		"templates/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: web}\nspec: {ports: [{port: 80}], selector: {app: web}}\n",
		"values.yaml":        "v: one\n",
	})
	realHelm := func(args ...string) {
		cmd := exec.Command(helm, append(args, "--kubeconfig", e.adminKubeconfig(t))...)
		cmd.Env = append(os.Environ(), "HOME="+e.home, "HELM_CACHE_HOME="+e.home+"/hc", "HELM_CONFIG_HOME="+e.home+"/hcfg", "HELM_DATA_HOME="+e.home+"/hd")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("helm %v: %v\n%s", args, err, out)
		}
	}
	realHelm("install", "web", chart, "-n", ns)
	realHelm("upgrade", "web", chart, "-n", ns, "--set", "v=two")
	t.Setenv("PATH", assetDir+string(os.PathListSeparator)+filepath.Dir(helm)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HELM_CACHE_HOME", e.home+"/hc")
	t.Setenv("HELM_CONFIG_HOME", e.home+"/hcfg")
	t.Setenv("HELM_DATA_HOME", e.home+"/hd")
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	ctx := context.Background()
	for c, want := range map[string]string{
		"helm uninstall web -n " + ns:       "DELETE",
		"helm -n " + ns + " rollback web 1": "write(s)",
	} {
		decision, reason, reqs := e.hookIn(t, proj, c)
		t.Logf("%s:\n%s", c, reason)
		if decision != "ask" || !strings.Contains(reason, "kube-belay preview with ") || !strings.Contains(reason, "/helm” “v4.3") || strings.Contains(reason, "did not preview") {
			t.Errorf("%q: %q\n%s", c, decision, reason)
		}
		if bad, dry := notDryRun(reqs); len(bad) > 0 || dry == 0 {
			t.Errorf("%q: %d dry run(s), sent %q", c, dry, bad)
		}
		_ = want
	}
	if _, err := e.adminCS.CoreV1().Services(ns).Get(ctx, "web", metav1.GetOptions{}); err != nil {
		t.Fatalf("the release's Service is gone: %v", err)
	}
	if cm, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(ctx, "web", metav1.GetOptions{}); err != nil || cm.Data["v"] != "two" {
		t.Fatalf("the release changed: %v %v", err, cm.Data)
	}
}

// -f in the hook: the person's kubeconfig outside the command's folder is
// not read; copied inside, kubectl fails on it (kind Config is not an API
// object) and nothing of it reaches the reason.
func TestW3Review2FileOutsideTheFolder(t *testing.T) {
	e := need(t)
	t.Setenv("PATH", assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	kc, _ := os.ReadFile(e.adminKubeconfig(t))
	decision, reason, reqs := e.hookIn(t, proj, "kubectl apply -f "+e.adminKubeconfig(t))
	if decision != "ask" || !strings.Contains(reason, "outside the folder") || len(reqs) != 0 {
		t.Errorf("outside: %q %d\n%s", decision, len(reqs), reason)
	}
	if err := os.WriteFile(filepath.Join(proj, "config"), kc, 0o600); err != nil {
		t.Fatal(err)
	}
	decision, reason, _ = e.hookIn(t, proj, "kubectl apply -f config")
	t.Logf("inside: %s", reason)
	if decision != "ask" || !strings.Contains(reason, "FAILED") {
		t.Errorf("inside: %q\n%s", decision, reason)
	}
	for _, l := range strings.Split(string(kc), "\n") {
		for _, part := range strings.Fields(l) {
			if len(part) > 20 && strings.Contains(reason, strings.Trim(part, `"`)) && !strings.Contains(part, "https://") {
				t.Errorf("kubeconfig text reached the reason: %.40s…", part)
			}
		}
	}
}

// Another client version: the hook does not preview. The machine this was
// written on has kubectl 1.21 in /usr/local/bin.
func TestW3Review2OtherClientVersion(t *testing.T) {
	e := need(t)
	old := "/usr/local/bin/kubectl"
	out, err := exec.Command(old, "version", "--client", "-o", "json").Output()
	if err != nil || strings.Contains(string(out), `"minor": "34"`) {
		t.Skip("no kubectl of another version at " + old)
	}
	t.Setenv("PATH", "/usr/local/bin"+string(os.PathListSeparator)+assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	decision, reason, reqs := e.hookIn(t, proj, "kubectl delete ns default")
	if decision != "ask" || !strings.Contains(reason, "this build knows kubectl 1.34 and Helm 4.3, yours is kubectl “v1.") || len(reqs) != 0 {
		t.Errorf("%q %d\n%s", decision, len(reqs), reason)
	}
	t.Logf("%s", reason)
}
