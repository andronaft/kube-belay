// Package scenarios runs kube-belay in front of a real cluster and checks
// two things per scenario: what kube-belay SAID in the prompt, and what
// REALLY happened in the cluster afterwards.
//
// With BELAY_E2E_KUBECONFIG set (the kind job in CI, see test/e2e/scenarios.sh)
// it runs against that cluster: real kubelets, controllers, garbage
// collector, local-path provisioner and metrics-server. Without it, it
// starts envtest (API server and etcd only) when the envtest binaries are
// there, so the "said" half and the harness run on any machine; every
// "really happened" half that needs a controller or a kubelet is skipped
// there with a reason.
//
// kube-belay is built in process the way `serve` builds it: upstream.Load
// on a kubeconfig file, the built-in policy, the proxy on a local TLS port
// with the session certificate. The test is the approver: it reads each
// held request from the queue, checks the prompt and answers.
package scenarios

import (
	"bytes"
	"context"
	"encoding/base64"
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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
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

// img runs every test pod: one small image, loaded into kind by
// scenarios.sh, so no scenario waits on a registry.
const img = "busybox:1.36.1"

var (
	env     *Env
	skipWhy string
)

// Env is the cluster and the kube-belay in front of it.
type Env struct {
	// Kind is set when the cluster is real (BELAY_E2E_KUBECONFIG).
	Kind    bool
	AdminKC string
	Admin   *rest.Config
	CS      *kubernetes.Clientset
	Dyn     dynamic.Interface
	Kubectl string
	Dir     string
	B       *Belay
}

// Belay is one kube-belay proxy with the test as its approver.
type Belay struct {
	Srv     *proxy.Server
	Q       *approve.Queue
	Rec     *recorder // every request sent upstream on the normal transport
	Upg     *recorder // on the upgrade transport (exec, attach, port-forward)
	AgentKC string
	Home    string
	LogDir  string
	Screen  *screen // what the serve terminal would print
	ps      *httptest.Server
}

// screen keeps the lines kube-belay prints for the person.
type screen struct {
	mu    sync.Mutex
	lines []string
}

func (s *screen) Printf(format string, args ...any) {
	s.mu.Lock()
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *screen) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// recorder sees every request kube-belay sends upstream, and its answer.
type recorder struct {
	next http.RoundTripper
	mu   sync.Mutex
	sent []sent
}

type sent struct {
	Method, Path, Query string
	DryRun              bool
	Code                int
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	resp, err := r.next.RoundTrip(req)
	s := sent{Method: req.Method, Path: req.URL.Path, Query: req.URL.RawQuery, DryRun: deleteopts.ServerDryRun(req.Method, req.URL.Query(), body)}
	if resp != nil {
		s.Code = resp.StatusCode
	}
	r.mu.Lock()
	r.sent = append(r.sent, s)
	r.mu.Unlock()
	return resp, err
}

func (r *recorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

// since returns the requests sent since mark whose path contains part.
func (r *recorder) since(mark int, part string) []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sent
	for _, s := range r.sent[mark:] {
		if strings.Contains(s.Path, part) {
			out = append(out, s)
		}
	}
	return out
}

func TestMain(m *testing.M) {
	if os.Getenv(pluginEnv) != "" {
		os.Exit(execPlugin())
	}
	dir, err := os.MkdirTemp("", "kube-belay-scenarios-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := 1
	func() {
		defer os.RemoveAll(dir)
		e := &Env{Dir: dir}
		if kc := os.Getenv("BELAY_E2E_KUBECONFIG"); kc != "" {
			e.Kind, e.AdminKC = true, kc
			e.Kubectl = os.Getenv("KUBECTL")
			if e.Kubectl == "" {
				e.Kubectl = "kubectl"
			}
		} else {
			assets := findAssets()
			if assets == "" {
				skipWhy = "no cluster: set BELAY_E2E_KUBECONFIG (kind, see test/e2e/scenarios.sh) or install the envtest binaries (make envtest-assets)"
				code = m.Run()
				return
			}
			te := &envtest.Environment{BinaryAssetsDirectory: assets}
			cfg, err := te.Start()
			if err != nil {
				fmt.Fprintln(os.Stderr, "envtest start:", err)
				return
			}
			defer te.Stop()
			e.AdminKC = filepath.Join(dir, "admin.kubeconfig")
			if err := os.WriteFile(e.AdminKC, []byte(certKubeconfig(cfg)), 0o600); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return
			}
			e.Kubectl = filepath.Join(assets, "kubectl")
		}
		cfg, err := clientcmd.BuildConfigFromFlags("", e.AdminKC)
		if err != nil {
			fmt.Fprintln(os.Stderr, "admin kubeconfig:", err)
			return
		}
		e.Admin = cfg
		e.CS = kubernetes.NewForConfigOrDie(cfg)
		e.Dyn = dynamic.NewForConfigOrDie(cfg)
		b, err := startBelay(e.AdminKC, filepath.Join(dir, "main"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "kube-belay start:", err)
			return
		}
		defer b.ps.Close()
		e.B = b
		env = e
		code = m.Run()
	}()
	os.Exit(code)
}

// startBelay builds kube-belay as `serve` does, from a kubeconfig file.
func startBelay(kubeconfig, dir string) (*Belay, error) {
	up, err := upstream.Load(kubeconfig, "")
	if err != nil {
		return nil, err
	}
	rec := &recorder{next: up.Transport}
	up.Transport = rec
	up.Client = &http.Client{Transport: rec}
	upg := &recorder{next: up.Upgrade}
	up.Upgrade = upg
	sess, err := session.New(time.Hour)
	if err != nil {
		return nil, err
	}
	logDir := filepath.Join(dir, "audit")
	logw, err := audit.Open(logDir, "scenarios")
	if err != nil {
		return nil, err
	}
	q := approve.NewQueue()
	scr := &screen{}
	srv := proxy.New(up, sess, policy.Default(), q, logw, scr)
	ps := httptest.NewUnstartedServer(srv)
	ps.TLS = sess.TLS.Clone()
	ps.EnableHTTP2 = true
	ps.StartTLS()
	kc := filepath.Join(dir, "agent.kubeconfig")
	if err := sess.WriteKubeconfig(kc, ps.URL, "e2e", "default"); err != nil {
		return nil, err
	}
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	return &Belay{Srv: srv, Q: q, Rec: rec, Upg: upg, AgentKC: kc, Home: home, LogDir: logDir, Screen: scr, ps: ps}, nil
}

func certKubeconfig(cfg *rest.Config) string {
	b := base64.StdEncoding.EncodeToString
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: e, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: e, user: {client-certificate-data: %q, client-key-data: %q}}]
contexts: [{name: e, context: {cluster: e, user: e}}]
current-context: e
`, cfg.Host, b(cfg.CAData), b(cfg.CertData), b(cfg.KeyData))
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

// need returns the environment, with no request left waiting from an
// earlier test.
func need(t *testing.T) *Env {
	t.Helper()
	if env == nil {
		t.Skip(skipWhy)
	}
	env.B.reset(t)
	return env
}

func (b *Belay) reset(t *testing.T) {
	b.Srv.SetPolicy(policy.Default())
	b.Srv.SetHold(60 * time.Second)
	for b.Q.Len() > 0 {
		a, _ := b.Q.Next(context.Background())
		b.Q.Answer(a, approve.Verdict{Action: policy.Deny, Note: "left over"})
		t.Logf("refused a request left over from an earlier test: %s", a.Req.Target())
	}
}

// needKind skips the rest of a test that needs real controllers or a
// kubelet when the cluster is envtest.
func (e *Env) needKind(t *testing.T, what string) {
	t.Helper()
	if !e.Kind {
		t.Skipf("envtest has no %s: this half runs only on kind (BELAY_E2E_KUBECONFIG)", what)
	}
}

type run struct {
	stdout, stderr string
	err            error
}

func (r run) String() string {
	return fmt.Sprintf("err=%v\nstdout:\n%s\nstderr:\n%s", r.err, r.stdout, r.stderr)
}

func kubectlCmd(ctx context.Context, kubectl, kc, home, stdin string, args ...string) run {
	cmd := exec.CommandContext(ctx, kubectl, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kc, "HOME="+home)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var o, er bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &er
	err := cmd.Run()
	return run{o.String(), er.String(), err}
}

// agent runs kubectl as the agent: through kube-belay.
func (e *Env) agent(stdin string, args ...string) run {
	return e.agentVia(e.B, 90*time.Second, stdin, args...)
}

func (e *Env) agentVia(b *Belay, d time.Duration, stdin string, args ...string) run {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return kubectlCmd(ctx, e.Kubectl, b.AgentKC, b.Home, stdin, args...)
}

func (e *Env) agentAsync(stdin string, args ...string) chan run {
	ch := make(chan run, 1)
	go func() { ch <- e.agent(stdin, args...) }()
	return ch
}

// admin runs kubectl with the real credentials, not through kube-belay:
// setup and the checks of what really happened.
func (e *Env) admin(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	r := kubectlCmd(ctx, e.Kubectl, e.AdminKC, e.Dir, stdin, args...)
	if r.err != nil {
		t.Fatalf("admin kubectl %v: %s", args, r)
	}
	return r.stdout
}

func (e *Env) adminTry(stdin string, args ...string) run {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	return kubectlCmd(ctx, e.Kubectl, e.AdminKC, e.Dir, stdin, args...)
}

// namespace creates a namespace for one test and deletes it afterwards
// (without waiting).
func (e *Env) namespace(t *testing.T, name string) string {
	t.Helper()
	e.adminTry("", "delete", "namespace", name, "--ignore-not-found", "--wait=true", "--timeout=60s")
	e.admin(t, "", "create", "namespace", name)
	t.Cleanup(func() { e.adminTry("", "delete", "namespace", name, "--wait=false") })
	return name
}

func (e *Env) apply(t *testing.T, ns, yaml string) {
	t.Helper()
	e.admin(t, strings.ReplaceAll(yaml, "NS", ns), "apply", "-f", "-")
}

func (b *Belay) next(t *testing.T) *approve.Ask {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	a, err := b.Q.Next(ctx)
	if err != nil {
		t.Fatal("no request was held for approval")
	}
	return a
}

func (b *Belay) answer(a *approve.Ask, act policy.Action, note string) {
	b.Q.Answer(a, approve.Verdict{Action: act, Note: note})
}

func wait(t *testing.T, ch chan run) run {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(120 * time.Second):
		t.Fatal("kubectl did not finish")
	}
	return run{}
}

// eventually polls cond every second until it is true or d passes.
func eventually(t *testing.T, d time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	end := time.Now().Add(d)
	last := ""
	for {
		ok, s := cond()
		if ok {
			return
		}
		last = s
		if time.Now().After(end) {
			t.Fatalf("after %s: %s (last seen: %s)", d, what, last)
		}
		time.Sleep(time.Second)
	}
}

func prompt(a *approve.Ask) string { return approve.Render(a, false) + approve.Keys(a) }

func findingIDs(a *approve.Ask) string {
	var s []string
	for _, f := range a.Findings {
		s = append(s, f.ID)
	}
	return strings.Join(s, ",")
}

func finding(a *approve.Ask, id string) (string, string, bool) {
	for _, f := range a.Findings {
		if f.ID == id {
			return f.Message, string(f.Severity), true
		}
	}
	return "", "", false
}

func hasFinding(t *testing.T, a *approve.Ask, id string, contains ...string) string {
	t.Helper()
	msg, _, ok := finding(a, id)
	if !ok {
		t.Errorf("finding %s missing; have %q\n%s", id, findingIDs(a), prompt(a))
		return ""
	}
	for _, c := range contains {
		if !strings.Contains(msg, c) {
			t.Errorf("%s: %q does not contain %q", id, msg, c)
		}
	}
	return msg
}

// claim and saw write the two halves of every scenario into the test log,
// so the CI log reads as "kube-belay said … / the cluster did …".
func claim(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Logf("SAID: "+format, args...)
}

func saw(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Logf("CLUSTER: "+format, args...)
}

// knownBroken checks behaviour a pending product fix changes. Until the
// fix's id is listed in BELAY_E2E_FIXED (comma-separated), a failing check
// is logged as KNOWN_BROKEN and the test stays green; once the fix merges,
// add its id to BELAY_E2E_FIXED in the CI job and the check is enforced.
// A check that already passes is logged too, so the switch can be flipped.
func knownBroken(t *testing.T, fix string, ok bool, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	enforced := false
	for _, f := range strings.Split(os.Getenv("BELAY_E2E_FIXED"), ",") {
		if strings.TrimSpace(f) == fix {
			enforced = true
		}
	}
	switch {
	case ok:
		t.Logf("FIXED (%s): %s", fix, msg)
	case enforced:
		t.Errorf("%s (fix %s is listed in BELAY_E2E_FIXED)", msg, fix)
	default:
		t.Logf("KNOWN_BROKEN (%s, waits for that fix): %s", fix, msg)
	}
}

// gap records a documented gap: the test asserts today's behaviour, and
// fails when it changes, so whoever adds the rule flips the test.
func gap(t *testing.T, id string, stillThere bool, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	if !stillThere {
		t.Errorf("GAP %s CLOSED? today's behaviour changed: %s. Update this test and docs/tested.md", id, msg)
		return
	}
	t.Logf("GAP %s: %s", id, msg)
}

func notFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not found")
}

var bg = context.Background()

var none = metav1.GetOptions{}

// settle waits for kubectl to finish, answering act to any further prompt
// it raises meanwhile (kubectl 1.34 retries a refused WebSocket upgrade
// over SPDY, which is asked again). It returns kubectl's result and how
// many more prompts there were.
func (b *Belay) settle(t *testing.T, ch chan run, act policy.Action) (run, int) {
	t.Helper()
	n := 0
	end := time.After(120 * time.Second)
	for {
		select {
		case r := <-ch:
			return r, n
		case <-end:
			t.Fatal("kubectl did not finish")
		case <-time.After(200 * time.Millisecond):
			for b.Q.Len() > 0 {
				a, _ := b.Q.Next(context.Background())
				b.answer(a, act, "")
				n++
			}
		}
	}
}

// lineWith returns the first line of s that contains sub, else s's first line.
func lineWith(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return strings.TrimSpace(l)
		}
	}
	return firstLine(s)
}
