package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/upstream"
)

// fake is a tiny in-memory API server: enough of the URL scheme, dry run,
// merge patch and upgrades to test the proxy without a cluster.
type fake struct {
	mu      sync.Mutex
	objs    map[string]map[string]any
	rv      int
	writes  []string // "METHOD path body" of persisted writes
	dryRuns int
	auth    map[string]bool
	echoed  bool
}

func newFake() *fake {
	f := &fake{objs: map[string]map[string]any{}, auth: map[string]bool{}}
	f.put("/api/v1/namespaces/default/configmaps/cm", map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "cm", "namespace": "default"}, "data": map[string]any{"k": "old"}})
	return f
}

func (f *fake) put(path string, o map[string]any) {
	f.rv++
	o["metadata"].(map[string]any)["resourceVersion"] = fmt.Sprint(f.rv)
	f.objs[path] = o
}

// touch changes the stored object behind the proxy's back.
func (f *fake) touch(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.put(path, f.objs[path])
}

func statusJSON(w http.ResponseWriter, code int, msg string, causes ...metav1.StatusCause) {
	st := metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: "Failure", Message: msg, Code: int32(code)}
	if len(causes) > 0 {
		st.Details = &metav1.StatusDetails{Causes: causes}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(st)
}

func merge(dst, patch map[string]any) {
	for k, v := range patch {
		if v == nil {
			delete(dst, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				merge(dm, pm)
				continue
			}
		}
		dst[k] = v
	}
}

func clone(o map[string]any) map[string]any {
	b, _ := json.Marshal(o)
	var c map[string]any
	json.Unmarshal(b, &c)
	return c
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.auth[r.Header.Get("Authorization")] = true
	f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/exec") && r.Header.Get("Upgrade") != "" {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n", r.Header.Get("Upgrade"))
		rw.Flush()
		line, _ := rw.ReadString('\n')
		rw.WriteString("echo:" + line)
		rw.Flush()
		f.mu.Lock()
		f.echoed = true
		f.mu.Unlock()
		return
	}
	dry := r.URL.Query().Get("dryRun") == "All"
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if dry {
		f.dryRuns++
		w.Header().Add("Warning", `299 - "fake server warning"`)
	}
	path := r.URL.Path
	write := func(code int, o map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(o)
	}
	switch r.Method {
	case http.MethodGet:
		if o, ok := f.objs[path]; ok {
			write(200, o)
			return
		}
		statusJSON(w, 404, "not found")
	case http.MethodPatch, http.MethodPut:
		o, ok := f.objs[path]
		if !ok {
			statusJSON(w, 404, "not found")
			return
		}
		if strings.Contains(string(body), "immutable") {
			statusJSON(w, 422, `ConfigMap "cm" is invalid: data: Invalid value: field is immutable`,
				metav1.StatusCause{Type: metav1.CauseTypeFieldValueInvalid, Field: "data", Message: "field is immutable"})
			return
		}
		var patch map[string]any
		if err := json.Unmarshal(body, &patch); err != nil {
			statusJSON(w, 400, "bad body")
			return
		}
		next := clone(o)
		if r.Method == http.MethodPut {
			next = patch
		} else {
			merge(next, patch)
		}
		if dry {
			write(200, next)
			return
		}
		f.writes = append(f.writes, r.Method+" "+path+" "+string(body))
		f.put(path, next)
		write(200, next)
	case http.MethodDelete:
		o, ok := f.objs[path]
		if !ok {
			statusJSON(w, 404, "not found")
			return
		}
		if !dry {
			f.writes = append(f.writes, r.Method+" "+path+" "+string(body))
			delete(f.objs, path)
		}
		write(200, o)
	default:
		statusJSON(w, 405, "method")
	}
}

type harness struct {
	t      *testing.T
	fake   *fake
	srv    *Server
	url    string
	client *http.Client
	q      *approve.Queue
	logDir string
	token  string
	sess   *session.Session
}

func newHarness(t *testing.T, pol string, hold time.Duration) *harness {
	t.Helper()
	f := newFake()
	up := httptest.NewTLSServer(f)
	t.Cleanup(up.Close)
	u, err := upstream.FromConfig(&rest.Config{Host: up.URL, BearerToken: "real-credential",
		TLSClientConfig: rest.TLSClientConfig{Insecure: true}}, "kind-test", "default")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := session.New(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Default()
	if pol != "" {
		if p, err = policy.Parse([]byte(pol), "belay.yaml"); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	logw, err := audit.Open(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logw.Close() })
	q := approve.NewQueue()
	s := New(u, sess, p, q, logw, nil)
	s.SetHold(hold)
	ps := httptest.NewUnstartedServer(s)
	ps.TLS = sess.TLS.Clone()
	ps.EnableHTTP2 = true
	ps.StartTLS()
	t.Cleanup(ps.Close)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(sess.CAPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}}
	return &harness{t: t, fake: f, srv: s, url: ps.URL, client: client, q: q, logDir: dir, token: sess.Token, sess: sess}
}

type result struct {
	code    int
	body    string
	warning []string
}

func (h *harness) do(method, path, body string, hdr map[string]string) result {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/merge-patch+json")
	req.Header.Set("User-Agent", "kubectl/v1.34.1 (test)")
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return result{resp.StatusCode, string(b), resp.Header.Values("Warning")}
}

func (h *harness) async(method, path, body string) chan result {
	ch := make(chan result, 1)
	go func() { ch <- h.do(method, path, body, nil) }()
	return ch
}

func (h *harness) next() *approve.Ask {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := h.q.Next(ctx)
	if err != nil {
		h.t.Fatal("no ask arrived")
	}
	return a
}

func wait(t *testing.T, ch chan result) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
	}
	return result{}
}

func (h *harness) writes() []string {
	h.fake.mu.Lock()
	defer h.fake.mu.Unlock()
	return append([]string{}, h.fake.writes...)
}

func (h *harness) verifyLog() []audit.Event {
	h.t.Helper()
	files, _ := audit.Files(h.logDir)
	_, _, p, err := audit.Verify(files)
	if err != nil || p != nil {
		h.t.Fatalf("log chain: %v %v", err, p)
	}
	evs, _ := audit.Read(files)
	return evs
}

const cmPath = "/api/v1/namespaces/default/configmaps/cm"
const patch = `{"data":{"k":"new"}}`

func TestNoTokenIsRefused(t *testing.T) {
	h := newHarness(t, "", time.Second)
	r := h.do("GET", cmPath, "", map[string]string{"Authorization": ""})
	if r.code != 401 || !strings.Contains(r.body, "no valid session token") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	r = h.do("GET", cmPath, "", map[string]string{"Authorization": "Bearer wrong"})
	if r.code != 401 {
		t.Fatal(r.code)
	}
	if len(h.fake.auth) != 0 {
		t.Fatal("a request without the token reached the API server")
	}
}

func TestReadsPassWithTheRealCredential(t *testing.T) {
	h := newHarness(t, "", time.Second)
	r := h.do("GET", cmPath, "", nil)
	if r.code != 200 || !strings.Contains(r.body, `"old"`) {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !h.fake.auth["Bearer real-credential"] || h.fake.auth["Bearer "+h.token] || len(h.fake.auth) != 1 {
		t.Fatalf("upstream saw %v", h.fake.auth)
	}
}

func TestWriteHeldThenApprovedForwardsTheSameBytes(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	ch := h.async("PATCH", cmPath, patch)
	a := h.next()
	if len(a.Changes) != 1 || a.Changes[0].Path != "data.k" || a.Changes[0].Old != "old" || a.Changes[0].New != "new" {
		t.Fatalf("changes %+v", a.Changes)
	}
	if len(h.writes()) != 0 {
		t.Fatal("written before approval")
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	r := wait(t, ch)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	w := h.writes()
	if len(w) != 1 || w[0] != "PATCH "+cmPath+" "+patch {
		t.Fatalf("writes %v", w)
	}
	if !strings.Contains(strings.Join(r.warning, "|"), "approved by a person") {
		t.Fatalf("warnings %v", r.warning)
	}
	evs := h.verifyLog()
	var verdicts []string
	for _, e := range evs {
		if e.Verdict != nil {
			verdicts = append(verdicts, e.Verdict.Action+"/"+e.Verdict.By)
		}
		if e.Event == "request" && e.BodySHA256 != a.Req.BodySHA256 {
			t.Fatal("logged body hash differs from the approved one")
		}
	}
	if strings.Join(verdicts, " ") != "held/kube-belay allow/person" {
		t.Fatalf("verdicts %v", verdicts)
	}
}

func TestRejectedWithANote(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	ch := h.async("DELETE", cmPath, "")
	a := h.next()
	h.q.Answer(a, approve.Verdict{Action: policy.Deny, Note: "keep it"})
	r := wait(t, ch)
	if r.code != 403 || !strings.Contains(r.body, "a person rejected request #1 (delete configmap/cm in default)") || !strings.Contains(r.body, `keep it`) {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var st metav1.Status
	if json.Unmarshal([]byte(r.body), &st) != nil || st.Reason != metav1.StatusReasonForbidden || st.Kind != "Status" {
		t.Fatalf("not a Status: %s", r.body)
	}
	if len(h.writes()) != 0 {
		t.Fatal("rejected write reached the server")
	}
}

func TestTimeoutThenLateApprovalLetsTheExactRetryThrough(t *testing.T) {
	h := newHarness(t, "", 300*time.Millisecond)
	ch := h.async("PATCH", cmPath, patch)
	a := h.next()
	r := wait(t, ch)
	if r.code != 403 || !strings.Contains(r.body, "is waiting for a person to approve it") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// The person answers after the agent was told to wait.
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	// A different body is not covered by the grant.
	ch2 := h.async("PATCH", cmPath, `{"data":{"k":"other"}}`)
	a2 := h.next()
	h.q.Answer(a2, approve.Verdict{Action: policy.Deny})
	if r := wait(t, ch2); r.code != 403 {
		t.Fatal("different body went through on the grant")
	}
	// The exact retry passes without a new prompt.
	r = h.do("PATCH", cmPath, patch, nil)
	if r.code != 200 {
		t.Fatalf("retry: %d %s", r.code, r.body)
	}
	if h.q.Len() != 0 || len(h.writes()) != 1 {
		t.Fatalf("queue %d writes %v", h.q.Len(), h.writes())
	}
	// The grant is used up.
	ch3 := h.async("PATCH", cmPath, patch)
	a3 := h.next()
	h.q.Answer(a3, approve.Verdict{Action: policy.Deny})
	wait(t, ch3)
}

func TestObjectChangedAfterLateApprovalIsAskedAgain(t *testing.T) {
	h := newHarness(t, "", 300*time.Millisecond)
	ch := h.async("PATCH", cmPath, patch)
	a := h.next()
	wait(t, ch)
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	h.fake.touch(cmPath) // someone else changes the object
	ch = h.async("PATCH", cmPath, patch)
	a2 := h.next()
	if !strings.Contains(a2.Repeat, "a person approved #1, but the object changed") {
		t.Fatalf("repeat %q", a2.Repeat)
	}
	h.q.Answer(a2, approve.Verdict{Action: policy.Allow})
	if r := wait(t, ch); r.code != 200 {
		t.Fatal(r.code, r.body)
	}
}

func TestObjectChangedWhileThePersonReadsIsAskedAgain(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	ch := h.async("PATCH", cmPath, patch)
	a := h.next()
	h.fake.touch(cmPath)
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	a2 := h.next()
	if !strings.Contains(a2.Repeat, "while you were reading") || a2.ID != a.ID {
		t.Fatalf("repeat %q id %s", a2.Repeat, a2.ID)
	}
	if len(h.writes()) != 0 {
		t.Fatal("written although the object changed")
	}
	h.q.Answer(a2, approve.Verdict{Action: policy.Allow})
	if r := wait(t, ch); r.code != 200 {
		t.Fatal(r.code)
	}
}

func TestClientGoneLateYesBecomesGrant(t *testing.T) {
	h := newHarness(t, "", 10*time.Second)
	req, _ := http.NewRequest("PATCH", h.url+cmPath, strings.NewReader(patch))
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/merge-patch+json")
	ctx, cancel := context.WithCancel(context.Background())
	req = req.WithContext(ctx)
	done := make(chan struct{})
	go func() { h.client.Do(req); close(done) }()
	a := h.next()
	cancel()
	<-done
	deadline := time.Now().Add(3 * time.Second)
	for !a.Detached() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !a.Detached() {
		t.Fatal("ask not detached after the client left")
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	if r := h.do("PATCH", cmPath, patch, nil); r.code != 200 {
		t.Fatal(r.code, r.body)
	}
}

func TestDeniedByRule(t *testing.T) {
	h := newHarness(t, "rules:\n  - name: no-cm-delete\n    match: {resources: [configmaps], verbs: [delete]}\n    action: deny\n    message: Config maps stay.\n", time.Second)
	r := h.do("DELETE", cmPath, "", nil)
	if r.code != 403 || !strings.Contains(r.body, `rule \"no-cm-delete\" (belay.yaml, line 2). Config maps stay.`) || !strings.Contains(r.body, "No person was asked") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if h.q.Len() != 0 || len(h.writes()) != 0 {
		t.Fatal("asked or written")
	}
}

func TestImpersonationIsDenied(t *testing.T) {
	h := newHarness(t, "", time.Second)
	r := h.do("GET", cmPath, "", map[string]string{"Impersonate-User": "system:admin"})
	if r.code != 403 || !strings.Contains(r.body, "act as another user") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if len(h.fake.auth) != 0 {
		t.Fatal("impersonated request reached the server")
	}
}

func TestServerRejectedDryRunIsNotForwarded(t *testing.T) {
	h := newHarness(t, "", time.Second)
	r := h.do("PATCH", cmPath, `{"data":{"immutable":"x"}}`, nil)
	if r.code != 422 || !strings.Contains(r.body, "field is immutable") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !strings.Contains(strings.Join(r.warning, "|"), "refused request #1 in a dry run") {
		t.Fatalf("warnings %v", r.warning)
	}
	if h.q.Len() != 0 || len(h.writes()) != 0 {
		t.Fatal("asked or written")
	}
}

func TestAllowedWriteCarriesFindingsAsWarnings(t *testing.T) {
	h := newHarness(t, "defaults: {write: allow}\n", time.Second)
	r := h.do("PATCH", cmPath, patch, nil)
	if r.code != 200 {
		t.Fatal(r.code, r.body)
	}
	if !strings.Contains(strings.Join(r.warning, "|"), "kube-belay: KB153 the API server warns: fake server warning") {
		t.Fatalf("warnings %v", r.warning)
	}
	for _, w := range r.warning {
		if !strings.HasPrefix(w, `299 - "`) {
			t.Fatalf("bad warning header %q", w)
		}
	}
}

func TestAgentDryRunPassesWithoutAsking(t *testing.T) {
	h := newHarness(t, "", time.Second)
	r := h.do("PATCH", cmPath+"?dryRun=All", patch, nil)
	if r.code != 200 || h.q.Len() != 0 || len(h.writes()) != 0 {
		t.Fatalf("%d queue=%d writes=%v", r.code, h.q.Len(), h.writes())
	}
}

func TestBodyCap(t *testing.T) {
	h := newHarness(t, "", time.Second)
	r := h.do("PATCH", cmPath, strings.Repeat("x", MaxBody+1), nil)
	if r.code != 413 {
		t.Fatal(r.code)
	}
}

func TestUpgradeIsAskedThenSpliced(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.sess.CAPEM)
	conn, err := tls.Dial("tcp", strings.TrimPrefix(h.url, "https://"), &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /api/v1/namespaces/default/pods/p/exec?command=sh&command=-c&command=date HTTP/1.1\r\nHost: x\r\n"+
		"Authorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: v5.channel.k8s.io\r\nContent-Length: 0\r\n\r\n", h.token)
	a := h.next()
	if a.Req.Verb != "exec" || strings.Join(a.Req.ExecCommand, " ") != "sh -c date" {
		t.Fatalf("ask %+v", a.Req)
	}
	if out := approve.Render(a, false); !strings.Contains(out, "runs `sh -c date` inside pod p") {
		t.Fatal(out)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("Upgrade") != "v5.channel.k8s.io" {
		t.Fatalf("status %d upgrade %q", resp.StatusCode, resp.Header.Get("Upgrade"))
	}
	fmt.Fprint(conn, "ping\n")
	line, err := br.ReadString('\n')
	if err != nil || line != "echo:ping\n" {
		t.Fatalf("spliced stream: %q %v", line, err)
	}
	if !h.fake.auth["Bearer real-credential"] {
		t.Fatal("upgrade went upstream without the real credential")
	}
}

// A7: client-go retries 429 with Retry-After on its own, and does not
// retry 403. That is why a held request is answered with 403.
func TestClientGoRetries429ButNot403(t *testing.T) {
	for _, code := range []int{429, 403} {
		var mu sync.Mutex
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			if code == 429 {
				w.Header().Set("Retry-After", "0")
			}
			statusJSON(w, code, "held")
		}))
		cs := kubernetes.NewForConfigOrDie(&rest.Config{Host: srv.URL})
		_, err := cs.CoreV1().ConfigMaps("default").Get(context.Background(), "x", metav1.GetOptions{})
		srv.Close()
		if err == nil {
			t.Fatal("expected an error")
		}
		mu.Lock()
		n := hits
		mu.Unlock()
		if code == 429 && n < 2 {
			t.Errorf("429: client-go made %d request(s); expected retries", n)
		}
		if code == 403 && n != 1 {
			t.Errorf("403: client-go made %d requests; expected exactly 1", n)
		}
		t.Logf("HTTP %d: client-go sent %d request(s)", code, n)
	}
}
