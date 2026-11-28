package session

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/tools/clientcmd"
)

func TestKubeconfigHoldsOnlyTheSession(t *testing.T) {
	s, err := New(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "x", "agent.kubeconfig")
	if err := s.WriteKubeconfig(path, "https://127.0.0.1:4443", "arn:aws:eks:eu-west-1:1:cluster/prod", "shop"); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	cfg, err := clientcmd.LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Contexts) != 1 || cfg.CurrentContext != "belay-arn:aws:eks:eu-west-1:1:cluster/prod" {
		t.Fatalf("contexts %v current %q", cfg.Contexts, cfg.CurrentContext)
	}
	ctx := cfg.Contexts[cfg.CurrentContext]
	if ctx.Namespace != "shop" || cfg.Clusters[ctx.Cluster].Server != "https://127.0.0.1:4443" {
		t.Fatal("cluster or namespace")
	}
	ai := cfg.AuthInfos[ctx.AuthInfo]
	if ai.Token != s.Token || ai.Exec != nil || len(ai.ClientKeyData) != 0 || ai.TokenFile != "" {
		t.Fatal("the agent kubeconfig must hold only the session token")
	}
	block, _ := pem.Decode(cfg.Clusters[ctx.Cluster].CertificateAuthorityData)
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || ca.NotAfter.After(time.Now().Add(2*time.Hour)) {
		t.Fatal("CA")
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("a private key was written to disk")
	}
}

func TestCheckToken(t *testing.T) {
	s, _ := New(time.Hour)
	if !s.CheckToken("Bearer "+s.Token) || s.CheckToken("Bearer "+s.Token+"x") || s.CheckToken(s.Token) || s.CheckToken("Bearer ") || s.CheckToken("") {
		t.Fatal("token check")
	}
	s2, _ := New(time.Hour)
	if s.Token == s2.Token || len(s.Token) != 64 {
		t.Fatal("tokens must be random, 32 bytes")
	}
}

func TestSafeDirName(t *testing.T) {
	if got := SafeDirName("arn:aws:eks:eu-west-1:1:cluster/prod"); strings.ContainsAny(got, ":/") {
		t.Fatal(got)
	}
	if SafeDirName("") != "default" {
		t.Fatal("empty")
	}
}

// L7: a leftover temp file with a loose mode does not make the kubeconfig
// loose; L6: the session knows when it is over.
func TestKubeconfigModeAndExpiry(t *testing.T) {
	s, err := New(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.kubeconfig")
	os.WriteFile(path+".tmp", []byte("old"), 0o644)
	if err := s.WriteKubeconfig(path, "https://127.0.0.1:1", "kind-x", ""); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if s.Expired(time.Now()) || !s.Expired(time.Now().Add(2*time.Hour)) {
		t.Fatal("expiry")
	}
}
