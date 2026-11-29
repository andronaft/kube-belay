package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/policy"
	"github.com/andronaft/kube-belay/internal/proxy"
	"github.com/andronaft/kube-belay/internal/session"
	"github.com/andronaft/kube-belay/internal/textsafe"
	"github.com/andronaft/kube-belay/internal/upstream"

	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// PreviewWrap, when set (tests only), wraps the transport to the API server
// underneath the dry-run guard, so a test sees what really goes out.
var PreviewWrap func(http.RoundTripper) http.RoundTripper

// PreviewStdin is the client's standard input (kubectl apply -f -).
var PreviewStdin io.Reader = os.Stdin

const previewUsage = `Usage: kube-belay preview [flags] -- kubectl|helm <command>

Runs the kubectl or helm command against your cluster with every write
stopped at kube-belay: each one is dry-run on the API server (dryRun=All),
explained, and answered with the dry run's result. Nothing is changed.

  kube-belay preview -- kubectl delete namespace shop
  kube-belay preview -- kubectl apply -f deploy.yaml
  kube-belay preview -- helm upgrade web ./chart -n shop

Flags:
`

// previewWrite is one write in the JSON output.
type previewWrite struct {
	ID       string                `json:"id"`
	Action   string                `json:"action"`
	Target   string                `json:"target"`
	DryRun   string                `json:"dryRun"` // ok, rejected, unknown
	Severity string                `json:"severity,omitempty"`
	Findings []consequence.Finding `json:"findings"`
	Changes  []consequence.Change  `json:"changes,omitempty"`
	Deleted  int                   `json:"deletedWithIt,omitempty"`
}

type previewReport struct {
	Command []string       `json:"command"`
	Context string         `json:"context"`
	Cluster string         `json:"cluster"`
	Changed bool           `json:"changed"` // always false
	Writes  []previewWrite `json:"writes"`
	Worst   string         `json:"worstSeverity,omitempty"`
	Unknown int            `json:"couldNotPreview"`
	// Refused are writes the API server refused in the dry run. One that
	// is refused only because an earlier write of the same command did not
	// really happen (its namespace, its CRD) would be sent in a real run,
	// and what it does was not judged.
	Refused int `json:"refusedInDryRun"`
	// RefusedRequests are requests of the command that kube-belay refused
	// to send at all (exec, attach, port-forward, proxy, a token, a
	// protocol upgrade): what they would do was not previewed.
	RefusedRequests []string `json:"refusedRequests"`
	Client          string   `json:"client"`
	ClientPath      string   `json:"clientPath"`
	ClientVersion   string   `json:"clientVersion"`
	// VersionWarning is set when the client is not the version whose flags
	// kube-belay knows: a flag may then be read wrong.
	VersionWarning string `json:"versionWarning,omitempty"`
	ExitCode       int    `json:"clientExitCode"`
	Stopped        string `json:"clientStopped,omitempty"`
	Note           string `json:"note,omitempty"`
}

// Preview runs `kube-belay preview`.
func Preview(args []string, stdout, stderr io.Writer) int {
	return preview(context.Background(), args, previewOpts{stdin: PreviewStdin}, stdout, stderr)
}

// previewOpts are what the caller of preview decides: the client's
// standard input, the folder it runs in ("" is the current one), the
// client binary (found and checked by the caller; "" means look it up on
// PATH), and whether the Claude Code hook runs it (then Helm also gets
// empty homes of its own).
type previewOpts struct {
	stdin   io.Reader
	workDir string
	bin     string
	// version is the client's version when the caller read it already
	// (the hook reads it once: review round 4).
	version string
	hook    bool
	// check is called on the kubeconfig before anything in it runs (the
	// hook's check of the credential plugin: review round 4, N1).
	check func(cfg *clientcmdapi.Config, name string) error
}

// preview is Preview with the client's standard input and folder given
// (the Claude Code hook gives it no input, since its own standard input is
// the hook's JSON, and the folder the agent's command would run in; ""
// is the current one). When parent ends, the client and everything it
// started are killed.
func preview(parent context.Context, args []string, opts previewOpts, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, previewUsage); fs.PrintDefaults() }
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig with your credentials (default: $KUBECONFIG or ~/.kube/config)")
	kctx := fs.String("context", "", "kubeconfig context (default: the current one)")
	timeout := fs.Duration("timeout", 60*time.Second, "stop the command after this long")
	settle := fs.Duration("settle", 5*time.Second, "stop the command when it is still running this long after its last write (it waits for something a preview never does)")
	output := fs.String("o", "text", "output: text or json")
	failOn := fs.String("fail-on", "", "exit with status 3 when a finding is at least this severe (info, warn, high, critical), or a write could not be dry-run or was refused in the dry run (it was not judged)")
	full := fs.Bool("full", false, "show every changed field and each request body")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *output != "text" && *output != "json" {
		fmt.Fprintln(stderr, "kube-belay preview: -o is text or json")
		return 2
	}
	failRank := consequence.Severity(*failOn).Rank()
	if *failOn != "" && failRank == 0 {
		fmt.Fprintln(stderr, "kube-belay preview: --fail-on is info, warn, high or critical")
		return 2
	}
	client, _, cargs, note, err := previewCommand(fs.Args())
	if err != nil {
		fmt.Fprintf(stderr, "kube-belay preview: %v\n", err)
		return 2
	}
	bin := opts.bin
	if bin == "" {
		if bin, err = exec.LookPath(client); err != nil {
			fmt.Fprintf(stderr, "kube-belay preview: %s is not on PATH\n", client)
			return 1
		}
	}
	cver, verr := opts.version, error(nil)
	if cver == "" {
		cver, verr = clientVersion(client, bin, opts.workDir)
	}
	vwarn := ""
	switch {
	case verr != nil:
		vwarn = fmt.Sprintf("kube-belay could not read the version of %s (%v): it knows the flags of %s %s only, and a flag of another version may be read wrong", bin, verr, client, generatedVersions[client])
	case majorMinor(cver) != generatedVersions[client]:
		vwarn = fmt.Sprintf("this %s is %s; kube-belay knows the flags of %s %s only, and a flag of another version may be read wrong: check the command yourself", client, cver, client, generatedVersions[client])
	}

	// Every transport to the API server carries reads and dry runs only.
	up, err := upstream.LoadChecked(*kubeconfig, *kctx, opts.check, PreviewWrap, proxy.DryRunOnly)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay preview:", err)
		return 1
	}
	version, err := serverVersion(up)
	if err != nil {
		fmt.Fprintf(stderr, "kube-belay preview: cannot reach the API server of context %q (%s): %v\n", up.Context, up.Server, err)
		return 1
	}
	sess, err := session.New(time.Hour)
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay preview:", err)
		return 1
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay preview:", err)
		return 1
	}
	dir, err := os.MkdirTemp("", "kube-belay-preview-")
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay preview:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	kc := filepath.Join(dir, "kubeconfig")
	var tokenFile *os.File
	if opts.hook {
		// In the hook the session token is not on disk (review round 5,
		// R5-2): an agent process could read it there while the preview is
		// up and use the proxy with your identity. The kubeconfig names
		// kube-belay itself as the credential plugin, which reads the token
		// from a descriptor the client inherits.
		tokenFile, err = hookTokenFile(dir, sess.Token)
		if err == nil {
			err = writeHookKubeconfig(kc, "https://"+ln.Addr().String(), sess.CAPEM, up.Context, up.Namespace)
		}
		if tokenFile != nil {
			defer tokenFile.Close()
		}
	} else {
		err = sess.WriteKubeconfig(kc, "https://"+ln.Addr().String(), up.Context, up.Namespace)
	}
	if err != nil {
		fmt.Fprintln(stderr, "kube-belay preview:", err)
		return 1
	}

	var mu sync.Mutex
	var asks []*approve.Ask
	var refusedReqs []string
	lastWrite := time.Time{}
	srv := proxy.New(up, sess, policy.Default(), approve.NewQueue(), nil, nil)
	srv.SetPreview(func(a *approve.Ask) {
		mu.Lock()
		asks = append(asks, a)
		lastWrite = time.Now()
		mu.Unlock()
	})
	srv.SetPreviewRefused(func(what string) {
		mu.Lock()
		refusedReqs = append(refusedReqs, what)
		mu.Unlock()
	})
	hs := &http.Server{Handler: srv, TLSConfig: sess.TLS.Clone(), ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	defer hs.Close()

	ctx, cancel := context.WithTimeout(parent, *timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, cargs...)
	noPlugins := filepath.Join(dir, "no-plugins")
	if err := os.Mkdir(noPlugins, 0o700); err != nil {
		fmt.Fprintln(stderr, "kube-belay preview:", err)
		return 1
	}
	cmd.Env = previewEnv(os.Environ(), kc, noPlugins, clientPath())
	if opts.hook {
		// An allowlisted environment (review round 5, R5-3).
		cmd.Env = append(allowEnv(os.Environ(), childBase), "KUBECONFIG="+kc, "KUBECTL_KUBERC=false", "HELM_DRIVER=secret", "HELM_PLUGINS="+noPlugins, "PATH="+clientPath())
		cmd.ExtraFiles = []*os.File{tokenFile} // fd 3, read by `kube-belay hook token --fd 3`
	}
	// kubectl's (and Helm's) discovery and HTTP cache goes into the
	// preview's own folder, not ~/.kube/cache (review round 3, R3-5): what
	// is there is shaped by the cluster and the proxy's random port. In
	// the hook Helm's homes are empty folders too (it runs only uninstall
	// and rollback, which need no repository).
	cmd.Env = append(cmd.Env, "KUBECACHEDIR="+filepath.Join(dir, "kube-cache"))
	if opts.hook {
		cmd.Env = append(cmd.Env, "HELM_CACHE_HOME="+filepath.Join(dir, "helm-cache"), "HELM_CONFIG_HOME="+filepath.Join(dir, "helm-config"), "HELM_DATA_HOME="+filepath.Join(dir, "helm-data"))
	}
	// The client gets a process group of its own, and the whole group is
	// killed when the preview stops it and when it ends: nothing it
	// started outlives the preview (or the hook that runs it).
	setProcessGroup(cmd)
	cmd.Stdin = opts.stdin
	cmd.Dir = opts.workDir
	var cout, cerr tail
	cmd.Stdout, cmd.Stderr = &cout, &cerr
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "kube-belay preview: starting %s: %v\n", client, err)
		return 1
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopped := ""
	var werr error
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
wait:
	for {
		select {
		case werr = <-done:
			break wait
		case <-tick.C:
			mu.Lock()
			idle := !lastWrite.IsZero() && time.Since(lastWrite) > *settle
			mu.Unlock()
			if idle {
				stopped = fmt.Sprintf("%s was still running %s after its last write and was stopped: it was waiting for something a preview never does (a deleted object to go, a rollout, a hook, --wait). Writes it would send after that are not shown", client, *settle)
				cancel()
				werr = <-done
				break wait
			}
		}
	}
	killProcessGroup(cmd)
	if stopped == "" && parent.Err() != nil {
		stopped = fmt.Sprintf("%s was stopped before it finished (the caller's time was up). Writes it would send after that are not shown", client)
	}
	if stopped == "" && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		stopped = fmt.Sprintf("%s was stopped after %s (--timeout). Writes it would send after that are not shown", client, *timeout)
	}
	_ = hs.Close()

	mu.Lock()
	defer mu.Unlock()
	rep := previewReport{Command: append([]string{client}, cargs...), Context: up.Context, Cluster: up.Server.String(), Client: client, ClientPath: bin, ClientVersion: cver, VersionWarning: vwarn, Stopped: stopped, Note: note, Writes: []previewWrite{}, RefusedRequests: append([]string{}, refusedReqs...)}
	var ee *exec.ExitError
	if errors.As(werr, &ee) {
		rep.ExitCode = ee.ExitCode()
	}
	var worst consequence.Severity
	created := map[string]bool{}
	for _, a := range asks {
		w := previewWrite{ID: a.ID, Action: a.Req.Action(), Target: a.Req.Target(), DryRun: a.Sim.State(), Findings: a.Findings, Changes: a.Changes}
		if w.Findings == nil {
			w.Findings = []consequence.Finding{}
		}
		if s := consequence.MaxSeverity(a.Findings); s != "" {
			w.Severity = string(s)
			if s.Rank() > worst.Rank() {
				worst = s
			}
		}
		if a.Blast != nil && a.Blast.Total > 1 {
			w.Deleted = a.Blast.Total - 1
		}
		if a.Sim.Err != nil {
			rep.Unknown++
		}
		// Helm's last update of the record it created in this same command
		// is always refused (the record was never stored): Helm's own
		// bookkeeping, judged when it was created.
		if rec := strings.HasPrefix(a.Req.Name+a.Req.CreateName, "sh.helm.release.v1."); rec && a.Req.GroupResource() == "secrets" {
			if a.Req.Verb == "create" && a.Sim.Rejected == nil {
				created[a.Req.Namespace+"/"+a.Req.CreateName] = true
			} else if a.Sim.Rejected != nil && created[a.Req.Namespace+"/"+a.Req.Name] {
				rep.Writes = append(rep.Writes, w)
				continue
			}
		}
		if a.Sim.Rejected != nil {
			rep.Refused++
		}
		rep.Writes = append(rep.Writes, w)
	}
	rep.Worst = string(worst)

	if *output == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		previewText(stdout, &rep, asks, version, *full, cerr.String())
	}
	// A write that was not judged is not a pass: one that could not be
	// dry-run, and one the dry run refused (it may be refused only because
	// the write before it did not really happen).
	if failRank > 0 && (worst.Rank() >= failRank || rep.Unknown > 0 || rep.Refused > 0 || len(rep.RefusedRequests) > 0) {
		return 3
	}
	return 0
}

func previewText(w io.Writer, rep *previewReport, asks []*approve.Ask, version string, full bool, clientErr string) {
	fmt.Fprintf(w, "kube-belay preview: %s\n", consequence.SafeText(strings.Join(rep.Command, " "), 300))
	fmt.Fprintf(w, "  cluster   %s (%s, Kubernetes %s)\n", rep.Context, rep.Cluster, version)
	fmt.Fprintf(w, "  client    %s %s\n", rep.ClientPath, rep.ClientVersion)
	if rep.VersionWarning != "" {
		fmt.Fprintf(w, "  WARNING   %s\n", rep.VersionWarning)
	}
	fmt.Fprintf(w, "  NOTHING WAS CHANGED. Reads went to the cluster. Every write stopped at kube-belay: it was sent to the\n  API server as a dry run only (dryRun=All), and %s got the dry run's answer.\n", rep.Client)
	if rep.Note != "" {
		fmt.Fprintf(w, "  (%s)\n", rep.Note)
	}
	fmt.Fprintln(w)
	for _, a := range asks {
		fmt.Fprint(w, approve.RenderPreview(a, full))
		fmt.Fprintln(w)
	}
	switch n := len(asks); {
	case n == 0 && rep.ExitCode != 0:
		// Review of the hook, F5: a client that failed has not shown what
		// it would do; "sent no write" would read as harmless.
		fmt.Fprintf(w, "%s FAILED (status %d) before it sent a write kube-belay saw: kube-belay does NOT know what the command would do.\n", rep.Client, rep.ExitCode)
		if strings.TrimSpace(clientErr) != "" {
			fmt.Fprintf(w, "%s said:\n", rep.Client)
			for _, l := range strings.Split(strings.TrimSpace(clientErr), "\n") {
				fmt.Fprintf(w, "  %s\n", textsafe.Cut(l, 300))
			}
		}
	case n == 0:
		fmt.Fprintf(w, "The command sent no write.\n")
	default:
		counts := map[consequence.Severity]int{}
		for _, a := range asks {
			counts[consequence.MaxSeverity(a.Findings)]++
		}
		var parts []string
		for _, s := range []consequence.Severity{consequence.Critical, consequence.High, consequence.Warn, consequence.Info} {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
			}
		}
		if counts[""] > 0 {
			parts = append(parts, fmt.Sprintf("%d with no finding", counts[""]))
		}
		fmt.Fprintf(w, "%d write(s) previewed, none sent: %s.\n", n, strings.Join(parts, ", "))
		if rep.Unknown > 0 {
			fmt.Fprintf(w, "%d of them could NOT be dry-run: kube-belay cannot tell what they do.\n", rep.Unknown)
		}
		if rep.Refused > 0 {
			fmt.Fprintf(w, "%d of them were REFUSED by the API server in the dry run, so their consequences were NOT judged. If one is refused only because something an earlier write of this command creates does not exist yet (\"not found\": its namespace, its CRD), the real command would send it: look at it yourself, or preview it again after the first part is applied.\n", rep.Refused)
		}
		fmt.Fprintf(w, "%s was answered with dry-run results, so what it printed (\"deleted\", \"configured\", \"deployed\") is not true and is not shown here.\n", rep.Client)
		if rep.Client == "helm" {
			fmt.Fprintf(w, "Helm reads back what it wrote, finds nothing and ends with an error: that is the preview, not your chart.\n")
		}
	}
	if n := len(rep.RefusedRequests); n > 0 {
		fmt.Fprintf(w, "kube-belay REFUSED %d request(s) of the command that a preview never sends (exec, attach, port-forward, proxy, a token, a protocol upgrade), so what they would do was NOT previewed:\n", n)
		for i, r := range rep.RefusedRequests {
			if i == 5 {
				fmt.Fprintf(w, "  … and %d more\n", n-5)
				break
			}
			fmt.Fprintf(w, "  %s\n", textsafe.Cut(r, 200))
		}
	}
	if rep.Stopped != "" {
		fmt.Fprintf(w, "%s.\n", rep.Stopped)
	}
	fmt.Fprintf(w, "What kube-belay does not see: what controllers, operators, webhooks and Helm hooks do after a write, and anything the command would send only after an earlier write had really happened.\n")
}

// tail keeps the last few kilobytes written to it.
type tail struct {
	mu sync.Mutex
	b  bytes.Buffer
}

const tailMax = 4 << 10

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b.Write(p)
	if n := t.b.Len(); n > tailMax {
		t.b.Next(n - tailMax)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.b.String()
}
