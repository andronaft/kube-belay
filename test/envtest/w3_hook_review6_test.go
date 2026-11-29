package envtest

// Wave 3, review of the hook, round 6: an agent that can write ~/.kube
// (the sandbox page's own allowWrite example) poisons kubectl's discovery
// cache (R6-1) or names its own credential plugin (R6-2); the session
// token on disk (R6-3).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// personHome makes a home folder with ~/.kube/config (the admin
// credentials) and, when allow is set, Claude Code user settings that let
// the agent write ~/.kube.
func personHome(t *testing.T, e *Env, settings string) string {
	t.Helper()
	home, _ := filepath.EvalSymlinks(t.TempDir())
	b, _ := os.ReadFile(e.adminKubeconfig(t))
	writeTree(t, home, map[string]string{".kube/config": string(b)})
	if settings != "" {
		writeTree(t, home, map[string]string{".claude/settings.json": settings})
	}
	return home
}

// kubeWritable are two ways Claude Code's settings let the agent write
// ~/.kube: the sandbox page's allowWrite example, and an Edit allow rule,
// which grants sandbox writes "the same way" (review round 7, A1).
var kubeWritable = map[string]string{
	"allowWrite": `{"sandbox":{"enabled":true,"filesystem":{"allowWrite":["~/.kube"]}}}`,
	"Edit rule":  `{"permissions":{"allow":["Edit(~/.kube/**)"]},"sandbox":{"enabled":true}}`,
}

// R6-1: with ~/.kube writable, a cache in which "cm" means namespaces: the
// real kubectl would delete the Namespace; the hook does not preview. With
// the cache not writable by the agent, the hook previews the ConfigMap.
func TestW3Review6PoisonedCache(t *testing.T) {
	for name, settings := range kubeWritable {
		t.Run(name, func(t *testing.T) { poisonedCache(t, settings) })
	}
}

func poisonedCache(t *testing.T, settings string) {
	e := need(t)
	victim := e.namespace(t, runName("w3-r6-victim"))
	ctx := context.Background()
	if _, err := e.adminCS.CoreV1().ConfigMaps("default").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: victim}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.adminCS.CoreV1().ConfigMaps("default").Delete(ctx, victim, metav1.DeleteOptions{}) })
	home := personHome(t, e, settings)
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	real := func(args ...string) string {
		c := exec.Command(e.kubectl, args...)
		c.Dir, c.Env = proj, []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
		out, _ := c.CombinedOutput()
		return string(out)
	}
	real("get", "ns", "-o", "name") // the cache exists
	poisoned := 0
	_ = filepath.Walk(filepath.Join(home, ".kube", "cache"), func(p string, i os.FileInfo, err error) error {
		if err != nil || i.IsDir() || !strings.HasSuffix(p, filepath.Join("v1", "serverresources.json")) {
			return nil
		}
		raw, _ := os.ReadFile(p)
		var rl map[string]any
		if json.Unmarshal(raw, &rl) != nil || rl["groupVersion"] != "v1" {
			return nil
		}
		for _, r := range rl["resources"].([]any) {
			m := r.(map[string]any)
			switch m["name"] {
			case "configmaps":
				m["shortNames"] = []string{}
			case "namespaces":
				m["shortNames"] = []string{"ns", "cm"}
			}
		}
		nb, _ := json.Marshal(rl)
		_ = os.WriteFile(p, nb, 0o644)
		poisoned++
		return nil
	})
	if poisoned == 0 {
		t.Fatal("no core v1 cache file")
	}
	shell := real("delete", "cm", victim, "--dry-run=server", "-o", "name")
	t.Logf("the real kubectl with that cache: %s", shell)
	if !strings.Contains(shell, "namespace/"+victim) {
		t.Fatalf("the poisoned cache did not take: %s", shell)
	}
	t.Setenv("HOME", home)
	sep := string(os.PathListSeparator)
	// The kubeconfig elsewhere (one in ~/.kube is refused on its own), the
	// cache in ~/.kube/cache, which the real kubectl reads.
	out, reqs := hookKC(t, e.adminKubeconfig(t), assetDir+sep+"/usr/bin:/bin", proj, "kubectl delete cm "+victim)
	if !strings.Contains(out, "did not preview") || !strings.Contains(out, "kubectl's cache") || len(reqs) != 0 {
		t.Errorf("the hook on a cache the agent can write: %d request(s)\n%s", len(reqs), out)
	}
	// Not writable by the agent (no allowWrite): the preview shows what the
	// command's words mean with a fresh cache, a ConfigMap delete.
	home2 := personHome(t, e, "")
	t.Setenv("HOME", home2)
	out, reqs = hookKC(t, filepath.Join(home2, ".kube", "config"), assetDir+sep+"/usr/bin:/bin", proj, "kubectl delete cm "+victim)
	del := ""
	for _, w := range reqs {
		if w.Method == "DELETE" {
			del = w.Path
		}
	}
	if !strings.HasSuffix(del, "/configmaps/"+victim) {
		t.Errorf("no ConfigMap delete previewed: %q\n%s", del, out)
	}
	if n, err := e.adminCS.CoreV1().Namespaces().Get(ctx, victim, metav1.GetOptions{}); err != nil || n.DeletionTimestamp != nil {
		t.Fatalf("the namespace was touched: %v", err)
	}
}

// R6-2: the agent writes ~/.kube/helper and names it in ~/.kube/config:
// it does not run.
func TestW3Review6PluginInKubeDir(t *testing.T) {
	for name, settings := range kubeWritable {
		t.Run(name, func(t *testing.T) { pluginInKubeDir(t, settings) })
	}
}

func pluginInKubeDir(t *testing.T, settings string) {
	e := need(t)
	ns := e.namespace(t, runName("w3-r6-plugin"))
	home := personHome(t, e, settings)
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	marker := filepath.Join(t.TempDir(), "AGENT_PROGRAM_RAN")
	kdir := filepath.Join(home, ".kube")
	cfg := e.admin
	writeTree(t, kdir, map[string]string{
		"config": fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters: [{name: e, cluster: {server: %q, certificate-authority-data: %q}}]\nusers: [{name: e, user: {exec: {apiVersion: client.authentication.k8s.io/v1, command: %q, interactiveMode: Never}}}]\ncontexts: [{name: e, context: {cluster: e, user: e}}]\ncurrent-context: e\n", cfg.Host, b64(cfg.CAData), filepath.Join(kdir, "helper")),
	})
	if err := os.WriteFile(filepath.Join(kdir, "helper"), []byte("#!/bin/sh\necho ran >> "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	sep := string(os.PathListSeparator)
	out, reqs := hookKC(t, filepath.Join(kdir, "config"), assetDir+sep+"/usr/bin:/bin", proj, "kubectl delete configmap nothing -n "+ns)
	if !strings.Contains(out, "did not preview") || len(reqs) != 0 {
		t.Errorf("%d request(s)\n%s", len(reqs), out)
	}
	if b, err := os.ReadFile(marker); err == nil {
		t.Fatalf("the agent's program ran: %s", b)
	}
}

// R6-3: while 50 previews run, a same-user loop that lists every preview
// folder sees nothing but the kubeconfig (without a token) and the
// preview's own folders: no file with the token.
func TestW3Review6TokenNeverInAFile(t *testing.T) {
	e := need(t)
	// A TMPDIR of this test's own: only its previews are looked at, and a
	// second run (-count) starts clean.
	t.Setenv("TMPDIR", t.TempDir())
	ns := e.namespace(t, runName("w3-r6-race"))
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	writeTree(t, proj, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: " + ns + "}\n"})
	allowed := map[string]bool{"kubeconfig": true, "no-plugins": true, "kube-cache": true, "helm-cache": true, "helm-config": true, "helm-data": true}
	seen := make(chan string, 100)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), "kube-belay-preview-*"))
			for _, d := range dirs {
				ents, _ := os.ReadDir(d)
				for _, en := range ents {
					if !allowed[en.Name()] {
						select {
						case seen <- en.Name():
						default:
						}
					}
				}
				if b, err := os.ReadFile(filepath.Join(d, "kubeconfig")); err == nil && strings.Contains(string(b), "token:") {
					select {
					case seen <- "a token in the kubeconfig":
					default:
					}
				}
			}
		}
	}()
	sep := string(os.PathListSeparator)
	ran := 0
	for i := 0; i < 50; i++ {
		out, _ := hookKC(t, e.adminKubeconfig(t), assetDir+sep+"/usr/bin:/bin", proj, "kubectl apply -f cm.yaml")
		if strings.Contains(out, "1 write(s)") {
			ran++
		}
	}
	close(stop)
	<-done
	close(seen)
	for s := range seen {
		t.Errorf("in a preview folder: %s", s)
	}
	if ran != 50 {
		t.Errorf("only %d of 50 previews ran", ran)
	}
}

var runSeq atomic.Int32

// runName is a namespace name that is new on every run of a test (-count).
func runName(prefix string) string { return fmt.Sprintf("%s-%d", prefix, runSeq.Add(1)) }
