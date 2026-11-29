package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// Two small helpers the hook starts as its own children (review round 5).
//
//   - `kube-belay hook token --fd 3` is the exec credential plugin of the
//     client's kubeconfig in a hook preview: it prints the preview's session
//     token, read from a file descriptor the client inherited, at offset 0
//     each time (R5-2). The token is never on disk: the file was unlinked
//     before the client started, so an agent process that reads the
//     preview's temporary folder finds a kubeconfig without it.
//   - `kube-belay hook exec-plugin --path P [--env K=V]… -- PLUGIN ARGS…`
//     runs your kubeconfig's credential plugin for kube-belay's own
//     connection: in a process group of its own, with an allowlisted
//     environment (R5-3) and the PATH P, killed with everything it started
//     when the hook goes away for any reason (R5-4: client-go starts the
//     plugin and cannot be told to kill it).

// selfExecutable is this program, which the hook names in the kubeconfigs
// it writes. Tests replace it.
var selfExecutable = func() (string, error) { return os.Executable() }

func hookToken(args []string, stdout, stderr io.Writer) int {
	fd := 3
	if len(args) == 2 && args[0] == "--fd" {
		if n, err := strconv.Atoi(args[1]); err == nil {
			fd = n
		}
	}
	f := os.NewFile(uintptr(fd), "token")
	if f == nil {
		fmt.Fprintln(stderr, "kube-belay hook token: no file descriptor", fd)
		return 1
	}
	// It must be the pipe the preview gave: anything else on that number
	// (a kubeconfig copied out of the preview and used by another process)
	// is not a token, and reading it could block.
	if st, err := f.Stat(); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		fmt.Fprintln(stderr, "kube-belay hook token: the descriptor holds no token")
		return 1
	}
	// One line, read a byte at a time so that the next ask finds its own,
	// for at most 5 s.
	line := make(chan []byte, 1)
	go func() {
		var b []byte
		one := make([]byte, 1)
		for len(b) < 4096 {
			n, err := f.Read(one)
			if n == 1 {
				if one[0] == '\n' {
					break
				}
				b = append(b, one[0])
			}
			if err != nil {
				break
			}
		}
		line <- b
	}()
	var b []byte
	select {
	case b = <-line:
	case <-time.After(5 * time.Second):
	}
	if len(b) == 0 {
		fmt.Fprintln(stderr, "kube-belay hook token: the descriptor holds no token")
		return 1
	}
	out, _ := json.Marshal(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential",
		"status": map[string]any{"token": strings.TrimSpace(string(b))},
	})
	fmt.Fprintf(stdout, "%s\n", out)
	return 0
}

func hookExecPlugin(args []string, stdout, stderr io.Writer) int {
	path := ""
	var extra []string
	for len(args) > 0 && args[0] != "--" {
		switch {
		case args[0] == "--path" && len(args) > 1:
			path, args = args[1], args[2:]
		case args[0] == "--env" && len(args) > 1:
			extra, args = append(extra, args[1]), args[2:]
		default:
			fmt.Fprintln(stderr, "kube-belay hook exec-plugin: usage: --path P [--env K=V]… -- PLUGIN ARGS…")
			return 2
		}
	}
	if len(args) < 2 {
		fmt.Fprintln(stderr, "kube-belay hook exec-plugin: no plugin")
		return 2
	}
	cmd := exec.CommandContext(context.Background(), args[1], args[2:]...)
	cmd.Env = append(append(allowEnv(os.Environ(), childBase, pluginAllow), "PATH="+path), extra...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	setProcessGroup(cmd)
	parent := os.Getppid() // before the start: the parent may already be going
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "kube-belay hook exec-plugin:", err)
		return 1
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			killProcessGroup(cmd)
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode()
			}
			if err != nil {
				return 1
			}
			return 0
		case <-stop:
			killProcessGroup(cmd)
			<-done
			return 1
		case <-tick.C:
			// The process that started this one (client-go, inside the
			// hook) is gone: the hook ended. So does the plugin.
			if os.Getppid() != parent {
				killProcessGroup(cmd)
				<-done
				return 1
			}
		}
	}
}

// tokenReads is how many times the client may ask for the token: kubectl
// asks once per process, Helm reads its kubeconfig twice, a refresh after a
// 401 asks again. Each ask takes one line; when they are used up the
// client's request fails, which the preview reports.
const tokenReads = 16

// hookTokenFile returns the read end of a pipe that holds the token,
// tokenReads times, one line each (review round 6, R6-3). There is no file
// at all: a file, even one created with O_EXCL and removed at once, has a
// name for a moment, and a same-user loop that opened it in that moment
// read the token once it was written (round 6: 23 of 30 previews before,
// and once in 50 tries with create-remove-write). `kube-belay hook token`
// reads one line from the descriptor.
func hookTokenFile(dir, token string) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	if tokenFileHook != nil {
		tokenFileHook(dir)
	}
	line := strings.TrimSpace(token) + "\n"
	for i := 0; i < tokenReads; i++ {
		if _, err := w.WriteString(line); err != nil {
			r.Close()
			w.Close()
			return nil, err
		}
	}
	w.Close()
	return r, nil
}

// tokenFileHook runs before the token is written (tests look at the
// folder then).
var tokenFileHook func(dir string)

// writeHookKubeconfig writes the client's kubeconfig for a hook preview:
// the proxy, its CA, and kube-belay as the credential plugin (no token).
func writeHookKubeconfig(path, server string, ca []byte, context, namespace string) error {
	self, err := selfExecutable()
	if err != nil {
		return err
	}
	name := "belay-" + context
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[name] = &clientcmdapi.Cluster{Server: server, CertificateAuthorityData: ca}
	cfg.AuthInfos[name] = &clientcmdapi.AuthInfo{Exec: &clientcmdapi.ExecConfig{
		APIVersion: "client.authentication.k8s.io/v1", Command: self, Args: []string{"hook", "token", "--fd", "3"},
		InteractiveMode: clientcmdapi.NeverExecInteractiveMode,
	}}
	cfg.Contexts[name] = &clientcmdapi.Context{Cluster: name, AuthInfo: name, Namespace: namespace}
	cfg.CurrentContext = name
	b, err := clientcmd.Write(*cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
