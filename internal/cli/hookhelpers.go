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
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 || st.Size() > 4096 {
		fmt.Fprintln(stderr, "kube-belay hook token: the descriptor holds no token")
		return 1
	}
	b := make([]byte, st.Size())
	if _, err := f.ReadAt(b, 0); err != nil {
		fmt.Fprintln(stderr, "kube-belay hook token:", err)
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
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "kube-belay hook exec-plugin:", err)
		return 1
	}
	parent := os.Getppid()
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

// hookTokenFile writes token into a new file in dir, opens it for reading
// and removes it: the open descriptor is the only way to it.
func hookTokenFile(dir, token string) (*os.File, error) {
	f, err := os.CreateTemp(dir, ".t-")
	if err != nil {
		return nil, err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.WriteString(token); err != nil {
		f.Close()
		return nil, err
	}
	f.Close()
	r, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return r, nil
}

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
