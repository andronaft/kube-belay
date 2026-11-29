// Package envtest runs kube-belay in front of a real kube-apiserver and
// etcd (from setup-envtest) and drives it with the real kubectl binary and
// with client-go. envtest has no kubelet, scheduler or controllers: pods
// never run, garbage collection never happens, and exec/port-forward cannot
// reach a container. Those limits are written down in docs/tested.md.
package envtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/deleteopts"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/proxy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/upstream"
)

var (
	env      *Env
	skipWhy  string
	assetDir string
)

// Env is the running API server with kube-belay in front of it.
type Env struct {
	admin     *rest.Config
	adminCS   *kubernetes.Clientset
	agentCS   *kubernetes.Clientset
	agentCfg  *rest.Config
	kubectl   string
	agentKC   string
	home      string
	srv       *proxy.Server
	q         *approve.Queue
	rec       *recorder
	upgrades  *recorder
	logDir    string
	proxyURL  string
	kubectlVV string
	// dir holds the agent kubeconfig, the audit log, the test HOME and the
	// envtest admin kubeconfig; TestMain removes it.
	dir string
}

// recorder sees every request kube-belay sends upstream.
type recorder struct {
	next http.RoundTripper
	mu   sync.Mutex
	sent []sent
}

type sent struct {
	Method, Path, Query, ContentType, BodySHA string
	Body                                      string
	DryRun                                    bool
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	sum := sha256.Sum256(body)
	r.mu.Lock()
	r.sent = append(r.sent, sent{req.Method, req.URL.Path, req.URL.RawQuery, req.Header.Get("Content-Type"), hex.EncodeToString(sum[:]),
		string(body), deleteopts.ServerDryRun(req.Method, req.URL.Query(), body)})
	r.mu.Unlock()
	r.mu.Lock()
	next := r.next
	r.mu.Unlock()
	return next.RoundTrip(req)
}

// writes returns the persisted (not dry-run) non-GET requests since mark.
// Whether a request was a dry run follows the API server's own rule
// (deleteopts.ServerDryRun, checked against kube-apiserver in
// TestServerDeleteDryRunRule): the query alone used to count, which hid a
// really persisted DELETE that carried ?dryRun=All and a body.
func (r *recorder) writes(mark int) []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sent
	for _, s := range r.sent[mark:] {
		if s.Method != http.MethodGet && !s.DryRun && !strings.Contains(s.Path, "accessreview") {
			out = append(out, s)
		}
	}
	return out
}

// swapNext puts wrap(next) in front of the API server for a test, and
// returns the function that puts the old one back. Under the lock: the
// proxy's requests read next concurrently.
func (r *recorder) swapNext(wrap func(http.RoundTripper) http.RoundTripper) func() {
	r.mu.Lock()
	old := r.next
	r.next = wrap(old)
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.next = old
		r.mu.Unlock()
	}
}

func (r *recorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

// findAssets returns the setup-envtest binaries: $KUBEBUILDER_ASSETS, else
// the newest version in setup-envtest's default store.
func findAssets() string {
	if d := os.Getenv("KUBEBUILDER_ASSETS"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	var roots []string
	for _, r := range []string{
		filepath.Join(h, "Library", "Application Support", "io.kubebuilder.envtest", "k8s"),
		filepath.Join(h, ".local", "share", "kubebuilder-envtest", "k8s"),
	} {
		dirs, _ := filepath.Glob(filepath.Join(r, "*"))
		for _, d := range dirs {
			if _, err := os.Stat(filepath.Join(d, "kube-apiserver")); err == nil {
				roots = append(roots, d)
			}
		}
	}
	sort.Strings(roots)
	if len(roots) == 0 {
		return ""
	}
	return roots[len(roots)-1]
}

func TestMain(m *testing.M) {
	assetDir = findAssets()
	if assetDir == "" {
		skipWhy = "no envtest binaries: run `make envtest-assets` (setup-envtest use 1.34.x) or set KUBEBUILDER_ASSETS"
		os.Exit(m.Run())
	}
	te := &envtest.Environment{BinaryAssetsDirectory: assetDir}
	cfg, err := te.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		os.Exit(1)
	}
	code := 1
	var dir string
	func() {
		// The test folder holds an admin kubeconfig of this throwaway API
		// server: it is removed after the server stops, also when a test
		// failed (they used to pile up in $TMPDIR). A panic or -timeout ends
		// the process before this runs.
		defer func() {
			if dir != "" {
				os.RemoveAll(dir)
			}
		}()
		defer te.Stop()
		e, d, err := start(cfg)
		dir = d
		if err != nil {
			fmt.Fprintln(os.Stderr, "kube-belay start:", err)
			return
		}
		env = e
		code = m.Run()
	}()
	os.Exit(code)
}

// start runs kube-belay in front of the API server. dir is the test
// folder it made ("" if none), returned also on an error so it can be
// removed.
func start(cfg *rest.Config) (e *Env, dir string, err error) {
	up, err := upstream.FromConfig(cfg, "envtest", "default")
	if err != nil {
		return nil, "", err
	}
	rec := &recorder{next: up.Transport}
	up.Transport = rec
	up.Client = &http.Client{Transport: rec}
	upgrades := &recorder{next: up.Upgrade}
	up.Upgrade = upgrades

	sess, err := session.New(time.Hour)
	if err != nil {
		return nil, "", err
	}
	dir, err = os.MkdirTemp("", "kube-belay-envtest-")
	if err != nil {
		return nil, "", err
	}
	logDir := filepath.Join(dir, "audit")
	logw, err := audit.Open(logDir, "envtest")
	if err != nil {
		return nil, dir, err
	}
	q := approve.NewQueue()
	srv := proxy.New(up, sess, policy.Default(), q, logw, nil)
	ps := httptest.NewUnstartedServer(srv)
	ps.TLS = sess.TLS.Clone()
	ps.EnableHTTP2 = true
	ps.StartTLS()
	// httptest serves on 127.0.0.1, which the session certificate covers.
	kc := filepath.Join(dir, "agent.kubeconfig")
	if err := sess.WriteKubeconfig(kc, ps.URL, "envtest", "default"); err != nil {
		return nil, dir, err
	}
	agentCfg, err := clientcmd.BuildConfigFromFlags("", kc)
	if err != nil {
		return nil, dir, err
	}
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o700)
	e = &Env{
		admin: cfg, adminCS: kubernetes.NewForConfigOrDie(cfg), agentCfg: agentCfg, agentCS: kubernetes.NewForConfigOrDie(agentCfg),
		kubectl: filepath.Join(assetDir, "kubectl"), agentKC: kc, home: home, srv: srv, q: q, rec: rec, upgrades: upgrades, logDir: logDir, proxyURL: ps.URL, dir: dir,
	}
	out, _ := exec.Command(e.kubectl, "version", "--client").CombinedOutput()
	e.kubectlVV = strings.TrimSpace(string(out))
	return e, dir, nil
}

func need(t *testing.T) *Env {
	t.Helper()
	if env == nil {
		t.Skip(skipWhy)
	}
	env.srv.SetPolicy(policy.Default())
	env.srv.SetHold(20 * time.Second)
	env.srv.SetObserve(false)
	env.srv.SetQuiet(false)
	env.srv.SetQuietAnnotationDomains(nil)
	env.srv.ResetQuietSession()
	env.srv.SetQuietNamespaces(nil)
	for env.q.Len() > 0 {
		// Do not let one failed test cascade: refuse what it left behind.
		a, _ := env.q.Next(context.Background())
		env.q.Answer(a, approve.Verdict{Action: policy.Deny, Note: "left over"})
		t.Logf("refused a request left over from an earlier test: %s", a.Req.Target())
	}
	return env
}

type run struct {
	stdout, stderr string
	err            error
}

func (r run) String() string {
	return fmt.Sprintf("err=%v\nstdout:\n%s\nstderr:\n%s", r.err, r.stdout, r.stderr)
}

func (e *Env) kubectlRun(stdin string, args ...string) run {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.kubectl, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+e.agentKC, "HOME="+e.home)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var o, er bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &er
	err := cmd.Run()
	return run{o.String(), er.String(), err}
}

func (e *Env) kubectlAsync(stdin string, args ...string) chan run {
	ch := make(chan run, 1)
	go func() { ch <- e.kubectlRun(stdin, args...) }()
	return ch
}

func (e *Env) next(t *testing.T) *approve.Ask {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, err := e.q.Next(ctx)
	if err != nil {
		t.Fatal("no request was held for approval")
	}
	return a
}

func (e *Env) answer(a *approve.Ask, act policy.Action, note string) {
	e.q.Answer(a, approve.Verdict{Action: act, Note: note})
}

func wait(t *testing.T, ch chan run) run {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(60 * time.Second):
		t.Fatal("kubectl did not finish")
	}
	return run{}
}

func findingIDs(a *approve.Ask) string {
	var s []string
	for _, f := range a.Findings {
		s = append(s, f.ID)
	}
	return strings.Join(s, ",")
}

func hasFinding(t *testing.T, a *approve.Ask, id string, contains ...string) {
	t.Helper()
	for _, f := range a.Findings {
		if f.ID != id {
			continue
		}
		for _, c := range contains {
			if !strings.Contains(f.Message, c) {
				t.Errorf("%s: %q does not contain %q", id, f.Message, c)
			}
		}
		return
	}
	t.Errorf("finding %s missing; have %s\n%s", id, findingIDs(a), approve.Render(a, false))
}

func (e *Env) namespace(t *testing.T, name string) string {
	t.Helper()
	e.setup(t, "", "create", "namespace", name)
	if e.srv.Quiet() {
		// Quiet mode applies only in namespaces the person names: the
		// quiet tests name each one they make.
		e.srv.AddQuietNamespace(name)
	}
	return name
}

var adminKCOnce sync.Once
var adminKC string

// adminKubeconfig writes the envtest admin credentials for setup steps that
// must not go through kube-belay.
func (e *Env) adminKubeconfig(t *testing.T) string {
	adminKCOnce.Do(func() {
		cfg := e.admin
		kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: e, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: e, user: {client-certificate-data: %q, client-key-data: %q}}]
contexts: [{name: e, context: {cluster: e, user: e}}]
current-context: e
`, cfg.Host, b64(cfg.CAData), b64(cfg.CertData), b64(cfg.KeyData))
		adminKC = filepath.Join(filepath.Dir(e.agentKC), "admin.kubeconfig")
		os.WriteFile(adminKC, []byte(kc), 0o600)
	})
	return adminKC
}

// setup runs kubectl with the envtest admin credentials (not through kube-belay).
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (e *Env) setup(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(e.kubectl, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+e.adminKubeconfig(t), "HOME="+e.home)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("admin kubectl %v: %v\n%s", args, err, out)
	}
	return string(out)
}
