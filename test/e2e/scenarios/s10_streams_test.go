package scenarios

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/policy"
)

const streamPods = `apiVersion: v1
kind: Pod
metadata: {name: ticker, namespace: NS, labels: {app: ticker}}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: c
      image: ` + img + `
      command: [sh, -c, 'mkdir -p /www && echo tunnel-ok > /www/index.html && httpd -p 8080 -h /www && i=0; while true; do i=$((i+1)); echo tick $i; sleep 1; done']
---
apiVersion: v1
kind: Pod
metadata: {name: echoer, namespace: NS}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: c
      image: ` + img + `
      stdin: true
      command: [sh, -c, 'while read l; do echo "got:$l"; done; sleep 3600']
`

// Scenario 10: the kubelet streams through kube-belay: logs -f with new
// lines, attach, and the rejected exec and port-forward.
func TestKubeletStreams(t *testing.T) {
	e := need(t)
	e.needKind(t, "kubelet")
	ns := e.namespace(t, "e2e-streams")
	e.apply(t, ns, streamPods)
	e.admin(t, "", "-n", ns, "wait", "pod/ticker", "pod/echoer", "--for=condition=Ready", "--timeout=90s")

	// logs -f: a read, not asked; lines written during the follow arrive.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	r := kubectlCmd(ctx, e.Kubectl, e.B.AgentKC, e.B.Home, "", "logs", "-f", "ticker", "-n", ns, "--tail=1")
	cancel()
	var ticks []int
	for _, l := range strings.Split(strings.TrimSpace(r.stdout), "\n") {
		if n, err := strconv.Atoi(strings.TrimPrefix(l, "tick ")); err == nil {
			ticks = append(ticks, n)
		}
	}
	if len(ticks) < 4 || ticks[len(ticks)-1]-ticks[0] < 3 || e.B.Q.Len() != 0 {
		t.Fatalf("logs -f should stream new lines through kube-belay without a prompt: ticks %v\n%s", ticks, r)
	}
	saw(t, "logs -f through kube-belay printed %d lines in 6 s, %d written during the follow (ticks %d..%d)", len(ticks), len(ticks)-1, ticks[0], ticks[len(ticks)-1])

	// exec, rejected: the command never runs.
	ch := e.agentAsync("", "exec", "ticker", "-n", ns, "--", "touch", "/tmp/belay-was-here")
	a := e.B.next(t)
	if a.Req.Verb != "exec" || !strings.Contains(strings.Join(a.Req.ExecCommand, " "), "touch /tmp/belay-was-here") {
		t.Fatalf("exec ask %+v", a.Req)
	}
	e.B.answer(a, policy.Deny, "no exec")
	if r, more := e.B.settle(t, ch, policy.Deny); r.err == nil {
		t.Fatalf("rejected exec succeeded: %s", r)
	} else {
		t.Logf("rejected exec (%d more prompt(s) for kubectl's retry): %s", more, firstLine(r.stderr))
	}
	if r := e.adminTry("", "-n", ns, "exec", "ticker", "--", "test", "-e", "/tmp/belay-was-here"); r.err == nil {
		t.Fatal("the rejected exec ran: /tmp/belay-was-here exists")
	}
	saw(t, "rejected exec: the file it would have made does not exist")

	// exec, approved.
	ch = e.agentAsync("", "exec", "ticker", "-n", ns, "--", "sh", "-c", "echo $((6*7))")
	a = e.B.next(t)
	e.B.answer(a, policy.Allow, "")
	if r, _ := e.B.settle(t, ch, policy.Allow); r.err != nil || strings.TrimSpace(r.stdout) != "42" {
		t.Fatalf("approved exec: %s", r)
	}

	// attach, rejected then approved.
	ch = e.agentAsync("rejected-line\n", "attach", "echoer", "-n", ns, "-i", "-c", "c")
	a = e.B.next(t)
	claim(t, "attach: %s %s held: %s", a.Req.Verb, a.Req.Target(), firstLine(prompt(a)))
	if a.Req.Verb != "attach" {
		t.Errorf("attach ask %+v", a.Req)
	}
	e.B.answer(a, policy.Deny, "")
	if r, more := e.B.settle(t, ch, policy.Deny); r.err == nil {
		t.Errorf("rejected attach succeeded: %s", r)
	} else {
		t.Logf("rejected attach (%d more prompt(s) for kubectl's retry): %s", more, firstLine(r.stderr))
	}
	ch = e.agentAsync("approved-line\n", "attach", "echoer", "-n", ns, "-i", "-c", "c")
	a = e.B.next(t)
	e.B.answer(a, policy.Allow, "")
	r, _ = e.B.settle(t, ch, policy.Allow)
	t.Logf("approved attach: %s", r)
	var logs string
	eventually(t, 20*time.Second, "the container read the approved line", func() (bool, string) {
		logs = e.adminTry("", "-n", ns, "logs", "echoer").stdout
		return strings.Contains(logs, "got:approved-line"), logs
	})
	if strings.Contains(logs, "rejected-line") {
		t.Errorf("the rejected attach reached the container: %q", logs)
	}
	saw(t, "attach: the approved line reached the container's stdin, the rejected one did not (container log %q)", strings.TrimSpace(logs))

	// port-forward, rejected: no tunnel.
	port := freePort(t)
	pctx, pcancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer pcancel()
	pf := make(chan run, 1)
	go func() {
		pf <- kubectlCmd(pctx, e.Kubectl, e.B.AgentKC, e.B.Home, "", "port-forward", "pod/ticker", "-n", ns, fmt.Sprintf("%d:8080", port))
	}()
	a = e.B.next(t)
	if a.Req.Verb != "portforward" {
		t.Fatalf("port-forward ask %+v", a.Req)
	}
	e.B.answer(a, policy.Deny, "")
	cl := &http.Client{Timeout: 3 * time.Second}
	got := ""
	if resp, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d/", port)); err == nil {
		resp.Body.Close()
		got = resp.Status
	}
	// kubectl may ask again on the first connection (the WebSocket and SPDY
	// paths); refuse whatever comes.
	for e.B.Q.Len() > 0 {
		a, _ := e.B.Q.Next(context.Background())
		e.B.answer(a, policy.Deny, "")
	}
	pcancel()
	<-pf
	if got == "200 OK" {
		t.Fatal("the rejected port-forward carried a request")
	}
	saw(t, "rejected port-forward: a request to the local port got no answer from the pod")
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
