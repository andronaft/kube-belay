package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/notify"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/proxy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/textsafe"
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
	policyPath := fs.String("policy", "", "policy file, \"builtin\" for the built-in defaults, or \"quiet\" (EXPERIMENTAL) for the built-in defaults with quiet mode on the contexts named with --quiet-context (default: ~/.config/kube-belay/belay.yaml, else the built-in defaults; ./belay.yaml is used only when named here)")
	var quietNames names
	var quietDomains, quietNamespaces names
	fs.Var(&quietNamespaces, "quiet-namespace", "with --policy quiet (EXPERIMENTAL): a namespace, by its exact name, where quiet mode applies (repeat for more; no wildcards; none named means nothing passes quietly)")
	fs.Var(&quietDomains, "quiet-annotation-domain", "with --policy quiet (EXPERIMENTAL): a domain of your own whose annotation keys (domain/key) may change quietly on Deployments and StatefulSets (repeat for more; exact, no wildcards; a domain Kubernetes or a common tool acts on is refused)")
	fs.Var(&quietNames, "quiet-context", "with --policy quiet (EXPERIMENTAL): a kubeconfig context, by its exact name, where a write whose dry run is one of three recognised changes passes without asking you (repeat for more; no wildcards; a name with \"prod\" in it is refused)")
	observe := fs.Bool("observe", false, "OBSERVE MODE: block and hold nothing; still dry-run, explain and log every write, and print a summary and a suggested belay.yaml at the end. It protects nothing.")
	notifyFlag := fs.Bool("notify", false, "also show a desktop notification when a request waits for you (macOS: osascript, Linux: notify-send); it names the request, never its content")
	showReads := fs.Bool("show-reads", false, "print a line for every read that passes (by default reads are counted: one line at most every 10s, and before the next other line); every read is in the log either way")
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
	quietOn, quietLines, err := quietCheck(*policyPath, quietNames, *observe, up.Context, up.ClusterName, up.Server.Hostname())
	if err == nil && *policyPath == policy.QuietName {
		err = quietProdServer(up.Server.String(), up.ProdServers)
	}
	if err == nil {
		err = quietDomainCheck(*policyPath, quietDomains)
	}
	if err == nil {
		err = quietNamespaceCheck(*policyPath, quietNamespaces)
	}
	if err == nil {
		err = quietPolicyFile(*policyPath, policy.UserFile())
	}
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay:", textsafe.Visible(err.Error()))
		return 2
	}
	if quietOn {
		pol.Source = "built-in defaults with quiet mode"
	}
	// A policy file found in ~/.config (not named with --policy) is used only
	// when it weakens nothing: an agent running as the person's OS user can
	// write that file, and it would be in force at the next start (R3-L5 of
	// the round-3 review). A weaker file must be named.
	if msg := unnamedWeakerPolicy(*policyPath, ppath, pol, policy.Target{Context: up.Context, Cluster: up.Server.String()}); msg != "" {
		fmt.Fprint(stderr, msg)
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
		Note:   "kube-belay " + Version + "; API server " + version + quietNote(quietOn, up.Context)})

	q := approve.NewQueue()
	srv := proxy.New(up, sess, pol, q, logw, console)
	srv.SetObserve(*observe)
	srv.SetShowReads(*showReads)
	srv.SetQuiet(quietOn)
	srv.SetQuietAnnotationDomains(quietDomains)
	srv.SetQuietNamespaces(quietNamespaces)
	if quietOn && len(quietNamespaces) == 0 {
		quietLines = append(quietLines, "quiet mode: no namespace named with --quiet-namespace, so nothing passes quietly")
	}
	// Say loudly which rules are in force and everything in them that is
	// weaker than the built-in defaults: a policy file the agent wrote must
	// not weaken kube-belay unseen (R2-H3 of the round-2 review).
	var rules string
	switch {
	case ppath == "" && *policyPath == policy.QuietName:
		rules = "built-in defaults with EXPERIMENTAL quiet mode (--policy quiet): reads pass; Secret reads, exec and port-forward wait for you; writes wait for you unless quiet mode recognises them"
	case ppath == "":
		rules = "built-in defaults: reads pass; Secret reads, writes, exec and port-forward wait for you"
	case *policyPath == "":
		abs, _ := filepath.Abs(ppath)
		rules = home(abs) + " (found in ~/.config, used because it weakens nothing; --policy builtin uses the built-in defaults)"
	default:
		abs, _ := filepath.Abs(ppath)
		rules = home(abs)
	}
	safeOut := textsafe.NewWriter(stdout) // the banner shows names from the kubeconfig and the policy file
	stdout = safeOut
	fmt.Fprintf(stdout, "kube-belay %s\n", Version)
	if *observe {
		fmt.Fprintf(stdout, "\n  *** OBSERVE MODE: NOTHING IS PROTECTED. Every request goes through to the cluster; ***\n")
		fmt.Fprintf(stdout, "  *** writes are dry-run and explained here first, and logged, but never blocked.   ***\n\n")
	}
	fmt.Fprintf(stdout, "  cluster   %s (%s, Kubernetes %s)\n", up.Context, up.Server, version)
	fmt.Fprintf(stdout, "  proxy     %s  (session %s)\n", proxyURL, sessionID)
	fmt.Fprintf(stdout, "  rules     %s\n", rules)
	if ppath != "" {
		fmt.Fprintf(stdout, "            sha256 %s\n", pol.SHA256)
	}
	if ppath != "" && *policyPath == "" {
		// R4-L6 of the round-4 review: a file found there is in force even
		// when it only adds deny rules, and its rule messages reach the agent.
		fmt.Fprintf(stdout, "            not named with --policy: if you did not write this file, look at it (an agent running as your OS user can write there; its rule messages reach the agent, marked as the file's words)\n")
	}
	if policy.LocalIgnored(*policyPath) {
		fmt.Fprintf(stdout, "            ./belay.yaml is here but NOT used: the agent can usually write in this folder. Use --policy ./belay.yaml to use it.\n")
	}
	through := pol.LetsThrough(policy.Target{Context: up.Context, Cluster: up.Server.String()})
	if quietOn {
		through = append(through, quietLines...)
	}
	for _, l := range rulesLines(*observe, through, pol.HoldTimeout.Duration) {
		fmt.Fprintln(stdout, l)
	}
	if !quietOn {
		for _, l := range quietLines {
			fmt.Fprintln(stdout, l)
		}
	}
	notifier := ""
	if *notifyFlag {
		if p, err := notify.Notifier(); err != nil {
			fmt.Fprintf(stdout, "  notify    off: %v; the terminal bell is the only signal\n", err)
		} else {
			notifier = p
			fmt.Fprintf(stdout, "  notify    a desktop notification for every request that waits (%s); it names the request, the prompt stays here\n", home(p))
		}
	}
	fmt.Fprintf(stdout, "  log       %s\n", home(dir))
	fmt.Fprintf(stdout, "  agent     export KUBECONFIG=%s\n", kcPath)
	fmt.Fprintf(stdout, "            and give the agent the rules: kube-belay agent-rules >> CLAUDE.md (or AGENTS.md)\n")
	if answers != "" {
		fmt.Fprintf(stdout, "\n  *** DEMO BUILD: answers come from %s, not from a person ***\n", answers)
	}
	if *observe {
		fmt.Fprintf(stdout, "\nRun your agent in another terminal with that KUBECONFIG. Nothing is asked here. Ctrl-C stops kube-belay and prints the summary.\n\n")
	} else {
		fmt.Fprintf(stdout, "\nRun your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.\n\n")
	}
	_ = safeOut.Flush()

	tty, _ := front.(*approve.TTY)
	if front == nil {
		tty = &approve.TTY{In: os.Stdin, Console: console, Bell: true}
		front = tty
	}
	if tty != nil && notifier != "" {
		tty.Notify = func(a *approve.Ask, more int) {
			body := notify.Text(a.ID, a.Req.Action(), a.Req.Target(), string(consequence.MaxSeverity(a.Findings)), more)
			go func() { _ = notify.Send(body) }()
		}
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
	go srv.WatchOutOfBand(ctx)
	if ppath != "" {
		go watchPolicy(ctx, ppath, pol.SHA256, console, logw)
	}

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
	// Every request still waiting gets a clear answer before the port
	// closes ("kube-belay was stopped", not a raw EOF), then the server
	// shuts down, giving open requests a moment to finish.
	if n := q.StopAll(approve.Verdict{Action: policy.Deny, By: "kube-belay", Note: approve.StopNote}); n > 0 {
		fmt.Fprintf(stdout, "\nkube-belay is stopping: %d waiting request(s) refused, and the agent was told why.\n", n)
	}
	sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = hs.Shutdown(sctx)
	scancel()
	_ = hs.Close()
	// A quiet write already sent runs on without its client; wait for its
	// answer (bounded), and say what is unknown about any still unfinished.
	if n := srv.WaitQuiet(10 * time.Second); n > 0 {
		fmt.Fprintf(stdout, "\nkube-belay is stopping with %d quiet write(s) still unanswered by the API server: each may have been stored (the lines above name them).\n", n)
	}
	if *observe {
		summary, suggested := srv.ObserveSummary(up.Context)
		fmt.Fprintf(stdout, "\n%s", summary)
		sp := filepath.Join(session.StateDir(), session.SafeDirName(up.Context), "suggested-belay.yaml")
		if err := os.WriteFile(sp, []byte(suggested), 0o600); err == nil {
			fmt.Fprintf(stdout, "  a suggested starting belay.yaml is in %s:\n\n%s\n", home(sp), suggested)
		} else {
			fmt.Fprintf(stdout, "  a suggested starting belay.yaml:\n\n%s\n", suggested)
		}
	}
	_ = logw.Log(audit.Event{Event: "session_end", Context: up.Context, Note: fmt.Sprintf("%d lines before this one", logw.Lines())})
	if sum, err := sessionSummary(dir, sessionID); err == nil {
		fmt.Fprintln(stdout)
		sum.Print(stdout)
		fmt.Fprintf(stdout, "  (again later: kube-belay log --summary --session %s", sessionID)
		if *logDir != "" {
			fmt.Fprintf(stdout, " --log-dir %s", home(dir))
		}
		fmt.Fprintln(stdout, ")")
	}
	fmt.Fprintf(stdout, "\nkube-belay stopped. The agent's kubeconfig now points at a closed port: its requests fail with \"connection refused\" until you start serve again (the kubeconfig path stays the same, so the agent needs no restart).\nLast log hash: %s\n(later, `kube-belay log verify --expect %s` shows whether anything was cut from the end of this session's log)\n", logw.LastHash(), logw.LastHash())
	_ = safeOut.Flush()
	return code
}

// gateLine is the banner line for the built-in strength of the gate. It
// used to say "nothing that changes the cluster passes without you", which
// was not true: no-op writes, the agent's own dry runs, and a Helm
// release's status-only record writes after the person's yes to its record
// read all pass without a prompt. A no-op and a dry run change nothing; the
// rest pass under a yes of the person's.
const gateLine = "a write that changes something waits for you, unless your Helm yes covers it"

// rulesLines are the banner lines under "rules": what the rules let
// through, and how long a held request waits. In observe mode nothing is
// held and everything passes, so neither the gate line nor the wait is
// true, and they are not printed (the banner said both under "NOTHING IS
// PROTECTED").
func rulesLines(observe bool, through []string, hold time.Duration) []string {
	var out []string
	if len(through) == 0 && !observe {
		out = append(out, "            "+gateLine)
	}
	for _, t := range through {
		out = append(out, "            WEAKER THAN THE BUILT-IN DEFAULTS: "+t)
	}
	if observe {
		return append(out, "            observe mode: these rules only decide what the summary counts as \"would have asked you\"; nothing is held, every request passes")
	}
	return append(out, fmt.Sprintf("  wait      a held request waits %s, then the agent is told to wait for you", hold))
}

// unnamedWeakerPolicy is the refusal to start (or "") when the policy file
// was found in ~/.config, not named with --policy, and is weaker than the
// built-in defaults.
func unnamedWeakerPolicy(flag, ppath string, pol *policy.Policy, t policy.Target) string {
	if flag != "" || ppath == "" {
		return ""
	}
	weaker := pol.LetsThrough(t)
	if len(weaker) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "kube-belay: %s was found but not named with --policy, and it is weaker than the built-in defaults:\n", textsafe.Visible(home(ppath)))
	for _, w := range weaker {
		fmt.Fprintf(&b, "  %s\n", textsafe.Visible(w))
	}
	fmt.Fprintf(&b, "An agent that runs as your OS user can write that file, so kube-belay uses a weaker file only when you name it.\nIf you wrote it: kube-belay serve --policy %s ...   Otherwise: --policy builtin, and look at the file.\n", textsafe.Visible(home(ppath)))
	return b.String()
}

// watchPolicy reads the policy file every few seconds. A change is printed
// loudly and logged, never loaded: the rules in force stay the ones the
// banner showed, and a file the agent rewrote does not take effect when
// serve is restarted without the person seeing the new banner.
func watchPolicy(ctx context.Context, path, sum string, c *approve.Console, logw *audit.Writer) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	last := sum
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := "deleted"
		if b, err := os.ReadFile(path); err == nil {
			h := sha256.Sum256(b)
			now = hex.EncodeToString(h[:])
		}
		if now == last {
			continue
		}
		last = now
		msg := fmt.Sprintf("the policy file %s CHANGED while kube-belay runs (sha256 now %s; it was %s at start). kube-belay did NOT load it: the rules shown at start stay in force. If you did not change it, the agent may have; check it before you restart serve.", home(path), now, sum)
		if now == sum {
			msg = fmt.Sprintf("the policy file %s is back to what it was at start (sha256 %s).", home(path), sum)
		}
		c.Bell()
		c.Now("%s  !!!    %s", time.Now().Format("15:04:05"), msg)
		_ = logw.Log(audit.Event{Event: "policy_changed", Path: path, Note: msg})
	}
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

// names is a repeatable string flag.
type names []string

func (n *names) String() string     { return strings.Join(*n, ",") }
func (n *names) Set(v string) error { *n = append(*n, v); return nil }

// quietCheck checks --policy quiet and --quiet-context against the context
// serve runs on. It refuses to start (err) on a flag that cannot mean what
// it says: --quiet-context without --policy quiet, --policy quiet without a
// name, a wildcard, observe mode, and any "prod" (any case) in a named
// context or in the context, kubeconfig cluster name or server host serve
// runs on. on is set when the context is one the person named, exactly;
// lines are what the banner says about it.
func quietCheck(policyFlag string, named []string, observe bool, ctx, cluster, host string) (on bool, lines []string, err error) {
	if policyFlag != policy.QuietName {
		if len(named) > 0 {
			return false, nil, errors.New("--quiet-context needs --policy quiet")
		}
		return false, nil, nil
	}
	if observe {
		return false, nil, errors.New("--policy quiet and --observe do not go together: observe mode lets every request through already")
	}
	if len(named) == 0 {
		return false, nil, errors.New("--policy quiet needs --quiet-context <context> for each kubeconfig context where writes may pass quietly; there is no default")
	}
	for _, n := range named {
		switch {
		case strings.TrimSpace(n) == "":
			return false, nil, errors.New("--quiet-context: an empty name")
		case strings.ContainsAny(n, "*?[]"):
			return false, nil, fmt.Errorf("--quiet-context %q: no wildcards; name each context exactly", n)
		case strings.Contains(strings.ToLower(n), "prod"):
			return false, nil, fmt.Errorf("--quiet-context %q: refused, the name contains \"prod\"; quiet mode is for clusters you can afford to break", n)
		}
	}
	for _, x := range []struct{ what, v string }{{"context", ctx}, {"kubeconfig cluster", cluster}, {"API server host", host}} {
		if strings.Contains(strings.ToLower(x.v), "prod") {
			return false, nil, fmt.Errorf("--policy quiet: refused, the %s %q contains \"prod\"; quiet mode is for clusters you can afford to break (use --policy builtin here)", x.what, x.v)
		}
	}
	for _, n := range named {
		if n == ctx {
			on = true
		}
	}
	if !on {
		return false, []string{fmt.Sprintf("  quiet     OFF: context %q is not one you named with --quiet-context (%s); every write asks as with --policy builtin", ctx, strings.Join(named, ", "))}, nil
	}
	return true, []string{fmt.Sprintf("EXPERIMENTAL quiet mode on context %q: in the namespaces you named, a write passes without you when kube-belay recognises its dry run as one of three changes and nothing else (an annotation under a domain you named on a Deployment or StatefulSet; more replicas on a Deployment no autoscaler targets, within ×2 and +10 this session; an image tag upgraded within its major version of the same repository on a Deployment without data volumes). Such a write is sent with the resourceVersion kube-belay read added, so the API server refuses it if the object changed. Each is printed here and logged. NOT SHIPPED in this release: six of seven review rounds found a way through it (docs/quiet.md)", ctx)}, nil
}

func quietNote(on bool, ctx string) string {
	if !on {
		return ""
	}
	return "; quiet mode on context " + ctx
}

// quietPolicyFile refuses --policy quiet when the person has a policy file
// that serve would otherwise use: quiet mode is the built-in defaults plus
// three recognised changes, and it would drop that file's rules
// (a deny the person relies on included) without a word. Refusing is
// simpler than mixing a file's rules with quiet mode, and the person
// decides which they want.
func quietPolicyFile(policyFlag, userFile string) error {
	if policyFlag != policy.QuietName || userFile == "" {
		return nil
	}
	if _, err := os.Stat(userFile); err != nil {
		return nil
	}
	return fmt.Errorf("--policy quiet uses the built-in defaults only and would ignore your policy file %s and every rule in it. Move that file away to use quiet mode, or keep it with --policy %s (without quiet mode)", home(userFile), home(userFile))
}

// quietDomainCheck refuses an annotation domain that is not a plain domain
// of the person's own: one Kubernetes, Helm or a common tool acts on.
func quietDomainCheck(policyFlag string, domains []string) error {
	if len(domains) > 0 && policyFlag != policy.QuietName {
		return errors.New("--quiet-annotation-domain needs --policy quiet")
	}
	for _, d := range domains {
		if why := consequence.ServiceDomain(d); why != "" {
			return fmt.Errorf("--quiet-annotation-domain %q: refused, it %s", d, strings.TrimPrefix(why, "has the prefix "+d+", "))
		}
	}
	return nil
}

// quietProdServer refuses quiet mode when another context of the
// kubeconfig whose context or cluster name contains "prod" points at the
// same API server: a context named dev for a production server.
func quietProdServer(server string, prodServers []string) error {
	norm := normalServer
	for _, p := range prodServers {
		if norm(p) == norm(server) {
			return fmt.Errorf("--policy quiet: refused, another context of your kubeconfig with \"prod\" in its name points at the same API server %s; quiet mode is for clusters you can afford to break", p)
		}
	}
	return nil
}

// normalServer is a server URL for comparing: lower case, no trailing dot
// on the host, the default port written out, no trailing slashes. An IP
// and a name for the same server still differ.
func normalServer(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[scheme]
	}
	return scheme + "://" + host + ":" + port + strings.TrimRight(u.Path, "/")
}

// quietNamespaceCheck refuses a namespace that is not a plain exact name,
// or that belongs to the cluster or its tooling by name.
func quietNamespaceCheck(policyFlag string, nss []string) error {
	if len(nss) > 0 && policyFlag != policy.QuietName {
		return errors.New("--quiet-namespace needs --policy quiet")
	}
	for _, n := range nss {
		switch {
		case n == "" || strings.ContainsAny(n, "*?[]/ "):
			return fmt.Errorf("--quiet-namespace %q: name each namespace exactly, no wildcards", n)
		case consequence.SystemNamespace(n):
			return fmt.Errorf("--quiet-namespace %q: refused, the name says it belongs to the cluster or its tooling", n)
		}
	}
	return nil
}
