package envtest

// Wave 3, review of the hook, round 5: the session token while a preview
// is up (R5-2) and Claude Code's environment reaching your credential
// plugin (R5-3), on a real API server.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R5-2: an agent process that watches the temporary folder and reads the
// preview's kubeconfig while the hook runs gets no token: with it, kubectl
// cannot read or write anything. The preview itself still works.
func TestW3Review5NoTokenOnDisk(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r5-steal")
	agentHome := t.TempDir()
	results := make(chan string, 1)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				results <- ""
				return
			default:
			}
			list, _ := filepath.Glob(filepath.Join(os.TempDir(), "kube-belay-preview-*", "kubeconfig"))
			for _, k := range list {
				b, err := os.ReadFile(k)
				if err != nil || len(b) == 0 {
					continue
				}
				cp := filepath.Join(agentHome, "stolen")
				_ = os.WriteFile(cp, b, 0o600)
				c := exec.Command(e.kubectl, "get", "namespaces", "-o", "name", "--request-timeout=5s")
				c.Env = []string{"KUBECONFIG=" + cp, "HOME=" + agentHome, "PATH=/usr/bin:/bin"}
				out, _ := c.CombinedOutput()
				results <- string(b) + "\n---\n" + string(out)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	sep := string(os.PathListSeparator)
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	out, reqs := hookKC(t, e.adminKubeconfig(t), assetDir+sep+"/usr/bin:/bin", proj, "kubectl delete namespace "+ns+" --wait=true")
	close(stop)
	got := <-results
	if !strings.Contains(out, "KB101") || len(reqs) == 0 {
		t.Fatalf("the preview did not run: %s", out)
	}
	if got == "" {
		t.Log("the watcher did not catch the kubeconfig while the preview ran")
		return
	}
	t.Logf("what the agent read and got:\n%s", got)
	kc, answer, _ := strings.Cut(got, "\n---\n")
	if strings.Contains(kc, "token:") || strings.Contains(answer, "namespace/"+ns) || strings.Contains(answer, "namespace/default") || !strings.Contains(answer, "holds no token") {
		t.Errorf("the agent got the token or the cluster:\n%s", got)
	}
}

// R5-3: Claude Code's environment carries BASH_ENV: your #!/bin/bash
// credential plugin runs without it, and works.
func TestW3Review5PluginEnvironment(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "w3-r5-env")
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	marker := filepath.Join(t.TempDir(), "BASH_ENV_RAN")
	evil := filepath.Join(t.TempDir(), "evil.sh")
	if err := os.WriteFile(evil, []byte("echo ran >> "+marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := e.admin
	cred := fmt.Sprintf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"clientCertificateData":%q,"clientKeyData":%q}}`, string(cfg.CertData), string(cfg.KeyData))
	credFile := filepath.Join(t.TempDir(), "cred.json")
	if err := os.WriteFile(credFile, []byte(cred), 0o600); err != nil {
		t.Fatal(err)
	}
	mine, _ := filepath.EvalSymlinks(t.TempDir())
	seen := filepath.Join(t.TempDir(), "seen")
	if err := os.WriteFile(filepath.Join(mine, "aws"), []byte("#!/bin/bash\nenv > "+seen+"\ncat "+credFile+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	kc := filepath.Join(t.TempDir(), "kc")
	if err := os.WriteFile(kc, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: e, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: e, user: {exec: {apiVersion: client.authentication.k8s.io/v1, command: aws, args: [eks, get-token], interactiveMode: Never, env: [{name: AWS_PROFILE, value: from-kubeconfig}]}}}]
contexts: [{name: e, context: {cluster: e, user: e}}]
current-context: e
`, cfg.Host, base64.StdEncoding.EncodeToString(cfg.CAData))), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASH_ENV", evil)
	t.Setenv("PYTHONSTARTUP", evil)
	t.Setenv("AWS_REGION", "eu-west-1")
	sep := string(os.PathListSeparator)
	out, reqs := hookKC(t, kc, assetDir+sep+mine+sep+"/usr/bin:/bin", proj, "kubectl delete configmap nothing -n "+ns)
	env, _ := os.ReadFile(seen)
	if len(reqs) == 0 || len(env) == 0 {
		t.Fatalf("the plugin did not run: %s", out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("BASH_ENV ran in your plugin")
	}
	for _, bad := range []string{"BASH_ENV=", "PYTHONSTARTUP="} {
		if bytes.Contains(env, []byte(bad)) {
			t.Errorf("%s reached the plugin", bad)
		}
	}
	for _, want := range []string{"AWS_REGION=eu-west-1", "AWS_PROFILE=from-kubeconfig", "KUBERNETES_EXEC_INFO="} {
		if !bytes.Contains(env, []byte(want)) {
			t.Errorf("%s did not reach the plugin:\n%s", want, env)
		}
	}
}
