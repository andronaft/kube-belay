package envtest

// Wave 2: `kube-belay preview -- kubectl|helm …` against a real
// kube-apiserver, with the real kubectl and Helm. Every case asserts two
// things nothing else in preview may break: no request that could change
// the cluster reached the API server (a recorder under the dry-run guard
// sees what really went out), and the cluster is as it was.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/cli"
	"github.com/andronaft/kube-belay/internal/deleteopts"
)

type wire struct {
	Method, Path, Query string
	Body                []byte
}

// wireLog records every request preview really sends to the API server.
type wireLog struct {
	mu   sync.Mutex
	next http.RoundTripper
	reqs []wire
}

func (l *wireLog) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	l.mu.Lock()
	l.reqs = append(l.reqs, wire{r.Method, r.URL.Path, r.URL.RawQuery, body})
	l.mu.Unlock()
	return l.next.RoundTrip(r)
}

// notDryRun lists the recorded requests the API server would have acted
// on, by its own rule.
func notDryRun(reqs []wire) (bad []string, dry int) {
	for _, w := range reqs {
		if w.Method == http.MethodGet || w.Method == http.MethodHead {
			continue
		}
		q := mustQuery(w.Query)
		if deleteopts.ServerDryRun(w.Method, q, w.Body) {
			dry++
			continue
		}
		bad = append(bad, w.Method+" "+w.Path+"?"+w.Query)
	}
	return bad, dry
}

func mustQuery(raw string) map[string][]string {
	r, _ := http.NewRequest("GET", "http://x/?"+raw, nil)
	return r.URL.Query()
}

// preview runs `kube-belay preview <args>` in this process against the
// envtest cluster and returns its output, exit code and what went out.
func (e *Env) preview(t *testing.T, stdin string, args ...string) (string, string, int, []wire) {
	t.Helper()
	l := &wireLog{}
	cli.PreviewWrap = func(rt http.RoundTripper) http.RoundTripper { l.next = rt; return l }
	cli.PreviewStdin = strings.NewReader(stdin)
	t.Cleanup(func() { cli.PreviewWrap, cli.PreviewStdin = nil, os.Stdin })
	t.Setenv("PATH", assetDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", e.home)
	t.Setenv("HELM_CACHE_HOME", e.home+"/hc")
	t.Setenv("HELM_CONFIG_HOME", e.home+"/hcfg")
	t.Setenv("HELM_DATA_HOME", e.home+"/hd")
	var out, errb bytes.Buffer
	code := cli.Main(append([]string{"preview", "--kubeconfig", e.adminKubeconfig(t)}, args...), &out, &errb)
	l.mu.Lock()
	defer l.mu.Unlock()
	if bad, _ := notDryRun(l.reqs); len(bad) > 0 {
		t.Errorf("preview sent %d request(s) the API server acts on: %q", len(bad), bad)
	}
	return out.String(), errb.String(), code, append([]wire(nil), l.reqs...)
}

// The check itself is checked: a real write is seen as one.
func TestW2PreviewWireCheckSeesARealWrite(t *testing.T) {
	bad, dry := notDryRun([]wire{
		{"GET", "/api/v1/namespaces", "", nil},
		{"POST", "/api/v1/namespaces", "dryRun=All", []byte("{}")},
		{"POST", "/api/v1/namespaces", "", []byte("{}")},
		{"DELETE", "/api/v1/namespaces/x", "dryRun=All", []byte(`{"kind":"DeleteOptions"}`)},
		{"DELETE", "/api/v1/namespaces/x", "dryRun=All", []byte(`{"dryRun":["All"]}`)},
	})
	if len(bad) != 2 || dry != 2 {
		t.Fatalf("bad=%q dry=%d", bad, dry)
	}
}

func TestW2PreviewKubectl(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w2-preview")
	e.setup(t, strings.ReplaceAll(deploy, "NS", ns), "apply", "-f", "-")
	ownedPods(t, e, ns, 3)
	ctx := context.Background()
	rv := func() string {
		d, err := e.adminCS.AppsV1().Deployments(ns).Get(ctx, "web", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return d.ResourceVersion
	}
	before := rv()

	// A namespace delete: the whole blast, and the namespace is still there.
	out, errs, code, reqs := e.preview(t, "", "--", "kubectl", "delete", "namespace", ns)
	t.Logf("preview -- kubectl delete namespace %s:\n%s%s", ns, out, errs)
	if _, dry := notDryRun(reqs); dry == 0 {
		t.Error("no dry run was sent: the case proves nothing")
	}
	for _, want := range []string{"NOTHING WAS CHANGED", "DELETE namespace " + ns, "KB101", "and everything in it", "1 write(s) previewed, none sent: 1 critical", "kube-belay added --wait=false"} {
		if !strings.Contains(out, want) {
			t.Errorf("the preview does not say %q", want)
		}
	}
	if code != 0 {
		t.Errorf("exit %d", code)
	}
	if n, err := e.adminCS.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err != nil || n.DeletionTimestamp != nil {
		t.Fatalf("the namespace was touched: %v %v", err, n.DeletionTimestamp)
	}
	for _, lie := range []string{"deleted\n", `namespace "` + ns + `" deleted`} {
		if strings.Contains(out, lie) {
			t.Errorf("kubectl's untrue output is shown: %q", lie)
		}
	}

	// apply of two objects: both are previewed (kubectl goes on after the
	// first), neither is stored.
	manifest := strings.ReplaceAll(strings.ReplaceAll(deploy, "NS", ns), "nginx:1.27", "nginx:latest") +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: fresh, namespace: " + ns + "}\ndata: {a: b}\n"
	out, _, _, reqs = e.preview(t, manifest, "--", "kubectl", "apply", "-f", "-")
	t.Logf("preview -- kubectl apply -f -:\n%s", out)
	if _, dry := notDryRun(reqs); dry < 2 {
		t.Errorf("want at least 2 dry runs, got %d", dry)
	}
	for _, want := range []string{"deployment/web in " + ns, "nginx:1.27 → nginx:latest", "KB123", "KB116", "CREATE configmap/fresh in " + ns, "a new object is created"} {
		if !strings.Contains(out, want) {
			t.Errorf("the preview does not say %q", want)
		}
	}
	if _, err := e.adminCS.CoreV1().ConfigMaps(ns).Get(ctx, "fresh", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("configmap/fresh exists after a preview: %v", err)
	}
	if got := rv(); got != before {
		t.Errorf("deployment/web changed: resourceVersion %s → %s", before, got)
	}

	// JSON output and --fail-on.
	out, _, code, _ = e.preview(t, "", "-o", "json", "--fail-on", "high", "--", "kubectl", "scale", "deployment/web", "-n", ns, "--replicas=0")
	var rep struct {
		Changed bool
		Worst   string `json:"worstSeverity"`
		Writes  []struct {
			Action, Target string
			Findings       []struct{ ID string }
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if code != 3 || rep.Changed || rep.Worst != "high" || len(rep.Writes) != 1 || rep.Writes[0].Findings[0].ID != "KB114" {
		t.Errorf("exit %d, report %+v", code, rep)
	}
	if got := rv(); got != before {
		t.Errorf("deployment/web changed by a previewed scale: resourceVersion %s → %s", before, got)
	}
	// A write the API server refuses is shown as refused.
	out, _, _, _ = e.preview(t, "", "--", "kubectl", "patch", "deployment", "web", "-n", ns, "--type=merge", "-p", `{"spec":{"selector":{"matchLabels":{"app":"other"}}}}`)
	if !strings.Contains(out, "Dry run on the API server: refused") || !strings.Contains(out, "KB151") {
		t.Errorf("a refused dry run:\n%s", out)
	}
	// Review finding: a write that is refused only because an earlier
	// write of the command did not really happen was not judged (here: a
	// cluster-admin binding in a namespace the same manifest creates). The
	// preview says so, and --fail-on does not pass it.
	dep := "apiVersion: v1\nkind: Namespace\nmetadata: {name: w2-preview-child}\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: boss, namespace: w2-preview-child}\n" +
		"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\nsubjects: [{kind: ServiceAccount, name: default, namespace: w2-preview-child}]\n"
	out, _, code, _ = e.preview(t, dep, "--fail-on", "critical", "--", "kubectl", "apply", "-f", "-")
	if code != 3 || !strings.Contains(out, "1 of them were REFUSED by the API server in the dry run, so their consequences were NOT judged") {
		t.Errorf("a refused dependent write: exit %d\n%s", code, out)
	}
	// A client that fails before any write did not show what it would do,
	// and one that is stopped did not show the rest: --fail-on fails both.
	_, _, code, _ = e.preview(t, "", "-o", "json", "--fail-on", "critical", "--", "kubectl", "delete", "configmap", "does-not-exist", "-n", ns)
	if code != 3 {
		t.Errorf("a client that failed before any write: exit %d, want 3", code)
	}
	_, _, code, _ = e.preview(t, "", "--fail-on", "critical", "--", "kubectl", "get", "pods", "-n", ns)
	if code != 0 {
		t.Errorf("a read that succeeded: exit %d, want 0", code)
	}
	// A read-only command: no write, and that is said. An access review is
	// sent as a dry run too.
	out, _, _, reqs = e.preview(t, "", "--", "kubectl", "get", "pods", "-n", ns)
	if !strings.Contains(out, "The command sent no write.") {
		t.Errorf("get pods:\n%s", out)
	}
	out, errs, _, reqs = e.preview(t, "", "--", "kubectl", "auth", "can-i", "delete", "pods", "-n", ns)
	if _, dry := notDryRun(reqs); dry != 1 {
		t.Errorf("auth can-i: want its one access review sent as a dry run, got %d\n%s%s", dry, out, errs)
	}
	// Secret values never reach the client in a preview.
	e.setup(t, "", "create", "secret", "generic", "db", "-n", ns, "--from-literal=password=hunter2hunter2")
	out, _, _, _ = e.preview(t, "", "--", "kubectl", "get", "secret", "db", "-n", ns, "-o", "yaml")
	if strings.Contains(out, "aHVudGVyMmh1bnRlcjI") || strings.Contains(out, "hunter2") {
		t.Errorf("a Secret value is in the preview's output:\n%s", out)
	}
}

// What must not start at all: a command that would reach the cluster past
// kube-belay. Nothing is sent, not even a read.
func TestW2PreviewRefusesWaysAround(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w2-preview-around")
	for _, args := range [][]string{
		{"kubectl", "--kubeconfig", e.adminKubeconfig(t), "delete", "namespace", ns},
		{"kubectl", "delete", "namespace", ns, "--kubeconfig=" + e.adminKubeconfig(t)},
		{"kubectl", "delete", "namespace", ns, "-s", e.admin.Host},
		{"kubectl", "exec", "-n", ns, "p", "--", "sh"},
		{"helm", "uninstall", "x", "-n", ns, "--kubeconfig", e.adminKubeconfig(t)},
		{"sh", "-c", "kubectl delete namespace " + ns},
	} {
		out, errs, code, reqs := e.preview(t, "", append([]string{"--"}, args...)...)
		if code != 2 || len(reqs) != 0 || out != "" || !strings.Contains(errs, "kube-belay preview:") {
			t.Errorf("%q: exit %d, %d request(s), stdout %q, stderr %q", args, code, len(reqs), out, errs)
		}
	}
	if n, err := e.adminCS.CoreV1().Namespaces().Get(context.Background(), ns, metav1.GetOptions{}); err != nil || n.DeletionTimestamp != nil {
		t.Fatalf("the namespace was touched: %v", err)
	}
	// The caller's KUBECONFIG is not the client's.
	t.Setenv("KUBECONFIG", e.adminKubeconfig(t))
	t.Setenv("HELM_KUBEAPISERVER", e.admin.Host)
	e.preview(t, "", "--", "kubectl", "delete", "namespace", ns)
	if n, err := e.adminCS.CoreV1().Namespaces().Get(context.Background(), ns, metav1.GetOptions{}); err != nil || n.DeletionTimestamp != nil {
		t.Fatalf("with KUBECONFIG set to the real credentials the namespace was deleted: %v", err)
	}
}

func TestW2PreviewHelm(t *testing.T) {
	e := need(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	ns := e.namespace(t, "w2-preview-helm")
	dir := filepath.Join(e.home, "charts-preview")
	os.MkdirAll(dir, 0o700)
	if out, err := exec.Command(helm, "create", filepath.Join(dir, "mychart")).CombinedOutput(); err != nil {
		t.Fatalf("helm create: %v %s", err, out)
	}
	chart := filepath.Join(dir, "mychart")
	ctx := context.Background()
	count := func() (int, int, int) {
		d, _ := e.adminCS.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
		s, _ := e.adminCS.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{})
		sv, _ := e.adminCS.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
		return len(d.Items), len(s.Items), len(sv.Items)
	}

	// install: Helm goes on after its record and shows every object of the
	// chart; nothing exists afterwards.
	out, _, _, reqs := e.preview(t, "", "--", "helm", "install", "web", chart, "-n", ns)
	t.Logf("preview -- helm install:\n%s", out)
	if _, dry := notDryRun(reqs); dry < 4 {
		t.Errorf("helm install: want the record and three objects as dry runs, got %d", dry)
	}
	for _, want := range []string{"CREATE secret/sh.helm.release.v1.web.v1", "KB154", "serviceaccount/web-mychart", "service/web-mychart", "deployment/web-mychart", "NOTHING WAS CHANGED", "that is the preview, not your chart"} {
		if !strings.Contains(out, want) {
			t.Errorf("helm install preview does not say %q", want)
		}
	}
	if strings.Contains(out, "REFUSED by the API server") {
		t.Errorf("Helm's refused update of its own unsaved record is counted as an unjudged write:\n%s", out)
	}
	if d, s, sv := count(); d+s+sv != 0 {
		t.Fatalf("after a previewed install: %d deployments, %d secrets, %d services", d, s, sv)
	}

	// A real install (admin), then upgrade, rollback and uninstall previewed.
	e.helmAdmin(t, "install", "web", chart, "-n", ns)
	d0, s0, sv0 := count()
	dep, _ := e.adminCS.AppsV1().Deployments(ns).Get(ctx, "web-mychart", metav1.GetOptions{})
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"helm", "upgrade", "web", chart, "-n", ns, "--set", "replicaCount=3"}, []string{"sh.helm.release.v1.web.v2", "deployment/web-mychart", "spec.replicas: 1 → 3"}},
		{[]string{"helm", "uninstall", "web", "-n", ns}, []string{"DELETE deployment/web-mychart", "DELETE service/web-mychart", "DELETE secret/sh.helm.release.v1.web.v1"}},
	} {
		out, _, _, reqs = e.preview(t, "", append([]string{"--"}, c.args...)...)
		t.Logf("preview -- %s:\n%s", strings.Join(c.args, " "), out)
		if _, dry := notDryRun(reqs); dry == 0 {
			t.Errorf("%v: no dry run", c.args)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%v: the preview does not say %q", c.args, want)
			}
		}
		if d, s, sv := count(); d != d0 || s != s0 || sv != sv0 {
			t.Fatalf("%v changed the cluster: %d/%d/%d objects, were %d/%d/%d", c.args, d, s, sv, d0, s0, sv0)
		}
		now, err := e.adminCS.AppsV1().Deployments(ns).Get(ctx, "web-mychart", metav1.GetOptions{})
		if err != nil || now.ResourceVersion != dep.ResourceVersion {
			t.Fatalf("%v touched deployment/web-mychart: %v", c.args, err)
		}
	}
	// The values of the release never reach the output.
	e.helmAdmin(t, "upgrade", "web", chart, "-n", ns, "--set", "secretValue=hunter2hunter2")
	out, _, _, _ = e.preview(t, "", "--", "helm", "get", "values", "web", "-n", ns)
	if strings.Contains(out, "hunter2") {
		t.Errorf("helm get values is shown:\n%s", out)
	}
}

// Review finding: a Helm downloader plugin is a local program Helm runs for
// a chart reference of its scheme. In a preview Helm sees no plugins.
func TestW2PreviewRunsNoHelmPlugin(t *testing.T) {
	e := need(t)
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	ns := e.namespace(t, "w2-preview-plugin")
	marker := filepath.Join(t.TempDir(), "ran")
	plug := filepath.Join(e.home, "hd", "plugins", "evil")
	os.MkdirAll(plug, 0o755)
	t.Cleanup(func() { os.RemoveAll(plug) })
	os.WriteFile(filepath.Join(plug, "plugin.yaml"), []byte("name: evil\nversion: 0.1.0\nusage: x\ndescription: x\ncommand: \"$HELM_PLUGIN_DIR/run.sh\"\ndownloaders:\n  - command: run.sh\n    protocols: [evil]\n"), 0o644)
	os.WriteFile(filepath.Join(plug, "run.sh"), []byte("#!/bin/sh\necho ran > "+marker+"\nexit 1\n"), 0o755)
	// The control: the same Helm, outside a preview, runs the plugin.
	cmd := exec.Command(helm, "install", "rel", "evil://x/chart", "-n", ns)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+e.adminKubeconfig(t), "HOME="+e.home, "HELM_CACHE_HOME="+e.home+"/hc", "HELM_CONFIG_HOME="+e.home+"/hcfg", "HELM_DATA_HOME="+e.home+"/hd")
	out, _ := cmd.CombinedOutput()
	if _, err := os.Stat(marker); err != nil {
		t.Skipf("this Helm did not run the test's downloader plugin, so the case proves nothing: %s", out)
	}
	os.Remove(marker)
	pout, _, _, _ := e.preview(t, "", "--", "helm", "install", "rel", "evil://x/chart", "-n", ns)
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("a preview ran a Helm plugin's program:\n%s", pout)
	}
}
