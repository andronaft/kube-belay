package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/proxy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/upstream"
)

// demoFrontend is set by the belaydemo build tag: a scripted approver for
// the demo and the kind end-to-end test. Release builds do not have it.
var demoFrontend func(path string, c *approve.Console) (approve.Frontend, error)

// Serve runs `kube-belay serve`.
func Serve(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig with the real credentials (default: $KUBECONFIG or ~/.kube/config)")
	kctx := fs.String("context", "", "kubeconfig context (default: the current one)")
	policyPath := fs.String("policy", "", "policy file (default: ./belay.yaml, then ~/.config/kube-belay/belay.yaml, then built-in defaults)")
	port := fs.Int("port", 0, "port on 127.0.0.1 (default: a free one)")
	wait := fs.Duration("wait", 0, "how long a request waits for you before the agent is told it is held (default: holdTimeout from the policy, 100s)")
	out := fs.String("kubeconfig-out", "", "where to write the agent's kubeconfig (default: ~/.local/state/kube-belay/<context>/agent.kubeconfig)")
	logDir := fs.String("log-dir", "", "log directory (default: ~/.local/state/kube-belay/audit)")
	answers := ""
	if demoFrontend != nil {
		fs.StringVar(&answers, "answers", "", "DEMO BUILD ONLY: file of scripted answers (y, n, m <note>, sleep <dur>), one per held request")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	console := approve.NewConsole(stdout)
	var front approve.Frontend
	switch {
	case answers != "":
		f, err := demoFrontend(answers, console)
		if err != nil {
			fmt.Fprintln(stderr, "kube-belay:", err)
			return 1
		}
		front = f
	case !approve.IsTerminal(os.Stdin):
		fmt.Fprintln(stderr, "kube-belay: serve needs an interactive terminal: you approve requests by pressing keys in it.\nRun it in its own terminal window, and run your agent in another one.")
		return 1
	}

	ppath, err := policy.Find(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	pol, err := policy.Load(ppath)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	if *wait > 0 {
		pol.HoldTimeout.Duration = *wait
	}

	up, err := upstream.Load(*kubeconfig, *kctx)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	version, err := serverVersion(up)
	if err != nil {
		fmt.Fprintf(stderr, "kube-belay: cannot reach the API server of context %q (%s): %v\n", up.Context, up.Server, err)
		return 1
	}

	sess, err := session.New(24 * time.Hour)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	proxyURL := "https://" + ln.Addr().String()
	kcPath := *out
	if kcPath == "" {
		kcPath = filepath.Join(session.StateDir(), session.SafeDirName(up.Context), "agent.kubeconfig")
	}
	if err := sess.WriteKubeconfig(kcPath, proxyURL, up.Context, up.Namespace); err != nil {
		fmt.Fprintln(stderr, "kube-belay:", err)
		return 1
	}
	dir := *logDir
	if dir == "" {
		dir = filepath.Join(session.StateDir(), "audit")
	}
	sessionID := session.SafeDirName(up.Context) + "-" + sess.ID
	logw, err := audit.Open(dir, sessionID)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay: opening the log:", err)
		return 1
	}
	defer logw.Close()
	_ = logw.Log(audit.Event{Event: "session_start", Context: up.Context, Cluster: up.Server.String(), Peer: proxyURL,
		Policy: &audit.PolicyRef{Rule: "", Action: "", File: pol.Source, SHA256: pol.SHA256},
		Note:   "kube-belay " + Version + "; API server " + version})

	q := approve.NewQueue()
	srv := proxy.New(up, sess, pol, q, logw, console)

	rules := pol.Source
	if ppath == "" {
		rules = "built-in defaults (no ./belay.yaml): reads pass, Secret reads and writes wait for you"
	}
	fmt.Fprintf(stdout, "kube-belay %s\n", Version)
	fmt.Fprintf(stdout, "  cluster   %s (%s, Kubernetes %s)\n", up.Context, up.Server, version)
	fmt.Fprintf(stdout, "  proxy     %s  (session %s)\n", proxyURL, sessionID)
	fmt.Fprintf(stdout, "  rules     %s\n", rules)
	fmt.Fprintf(stdout, "  wait      a held request waits %s, then the agent is told to wait for you\n", pol.HoldTimeout.Duration)
	fmt.Fprintf(stdout, "  log       %s\n", home(dir))
	fmt.Fprintf(stdout, "  agent     export KUBECONFIG=%s\n", kcPath)
	if answers != "" {
		fmt.Fprintf(stdout, "\n  *** DEMO BUILD: answers come from %s, not from a person ***\n", answers)
	}
	fmt.Fprintf(stdout, "\nRun your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.\n\n")

	tty, _ := front.(*approve.TTY)
	if front == nil {
		tty = &approve.TTY{In: os.Stdin, Console: console, Bell: true}
		front = tty
	}

	hs := &http.Server{
		Handler:           srv,
		TLSConfig:         sess.TLS.Clone(),
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS handshake noise from port scans
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 2)
	go func() { errc <- hs.ServeTLS(ln, "", "") }()
	go func() { errc <- front.Run(ctx, q) }()

	code := 0
	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "kube-belay:", err)
			code = 1
		}
	}
	if tty != nil {
		tty.Close()
	}
	_ = hs.Close()
	_ = logw.Log(audit.Event{Event: "session_end", Context: up.Context, Note: fmt.Sprintf("%d lines before this one", logw.Lines())})
	fmt.Fprintf(stdout, "\nkube-belay stopped. The agent's kubeconfig now points at a closed port.\nLast log hash: %s\n(later, `kube-belay log verify --expect %s` shows whether anything was cut from the end of this session's log)\n", logw.LastHash(), logw.LastHash())
	return code
}

func serverVersion(up *upstream.Upstream) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type result struct {
		v   string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := up.Discovery.ServerVersion()
		if err != nil {
			ch <- result{"", err}
			return
		}
		ch <- result{v.GitVersion, nil}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
