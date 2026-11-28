// Command envcluster starts a kube-apiserver and etcd from setup-envtest
// and writes an admin kubeconfig, so kube-belay can be tried on a machine
// where kind does not run. There is no kubelet: pods never start.
//
//	go run ./test/envcluster -out /tmp/envtest.kubeconfig
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"

	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

func main() {
	out := flag.String("out", "envtest.kubeconfig", "where to write the admin kubeconfig")
	flag.Parse()
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		h, _ := os.UserHomeDir()
		var found []string
		for _, r := range []string{filepath.Join(h, "Library", "Application Support", "io.kubebuilder.envtest", "k8s"), filepath.Join(h, ".local", "share", "kubebuilder-envtest", "k8s")} {
			m, _ := filepath.Glob(filepath.Join(r, "*", "kube-apiserver"))
			found = append(found, m...)
		}
		sort.Strings(found)
		if len(found) == 0 {
			fmt.Fprintln(os.Stderr, "no envtest binaries; run: setup-envtest use 1.34.x")
			os.Exit(1)
		}
		assets = filepath.Dir(found[len(found)-1])
	}
	te := &envtest.Environment{BinaryAssetsDirectory: assets}
	cfg, err := te.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer te.Stop()
	b64 := base64.StdEncoding.EncodeToString
	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: envtest, cluster: {server: %q, certificate-authority-data: %q}}]
users: [{name: envtest-admin, user: {client-certificate-data: %q, client-key-data: %q}}]
contexts: [{name: envtest, context: {cluster: envtest, user: envtest-admin, namespace: default}}]
current-context: envtest
`, cfg.Host, b64(cfg.CAData), b64(cfg.CertData), b64(cfg.KeyData))
	if err := os.WriteFile(*out, []byte(kc), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("envtest API server at %s\nadmin kubeconfig: %s\nkubectl: %s\nCtrl-C stops it.\n", cfg.Host, *out, filepath.Join(assets, "kubectl"))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
