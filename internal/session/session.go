// Package session makes what one `kube-belay serve` run hands to the
// agent: a throw-away CA and server certificate for 127.0.0.1, a random
// bearer token, and a kubeconfig that points at the proxy. None of it
// contains the human's credentials, and the private key never touches disk.
package session

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// Session is one proxy run.
type Session struct {
	ID      string
	Token   string
	CAPEM   []byte
	TLS     *tls.Config
	Expires time.Time
}

// New creates the CA, the leaf certificate and the token.
func New(lifetime time.Duration) (*Session, error) {
	if lifetime <= 0 || lifetime > 24*time.Hour {
		lifetime = 24 * time.Hour
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ca := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "kube-belay session CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(lifetime),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "kube-belay"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	id := make([]byte, 3)
	_, _ = rand.Read(id)
	return &Session{
		ID:      hex.EncodeToString(id),
		Token:   hex.EncodeToString(tok),
		CAPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		Expires: now.Add(lifetime),
		TLS: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

// CheckToken compares the bearer token in constant time.
func (s *Session) CheckToken(header string) bool {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header[len(prefix):]), []byte(s.Token)) == 1
}

// Expired reports whether the session's lifetime (at most 24 h, the life
// of its certificate) is over (L6).
func (s *Session) Expired(now time.Time) bool { return !s.Expires.IsZero() && now.After(s.Expires) }

// ContextName is the context name in the agent kubeconfig.
func ContextName(original string) string { return "belay-" + original }

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SafeDirName turns a context name (EKS ARNs contain : and /) into a
// directory name.
func SafeDirName(context string) string {
	s := unsafeChars.ReplaceAllString(context, "_")
	if s == "" {
		s = "default"
	}
	return s
}

// Kubeconfig is the agent's kubeconfig: the proxy URL, the session CA and
// token, and only this one context.
func (s *Session) Kubeconfig(proxyURL, originalContext, namespace string) ([]byte, error) {
	name := ContextName(originalContext)
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[name] = &clientcmdapi.Cluster{Server: proxyURL, CertificateAuthorityData: s.CAPEM}
	cfg.AuthInfos[name] = &clientcmdapi.AuthInfo{Token: s.Token}
	cfg.Contexts[name] = &clientcmdapi.Context{Cluster: name, AuthInfo: name, Namespace: namespace}
	cfg.CurrentContext = name
	return clientcmd.Write(*cfg)
}

// WriteKubeconfig writes the agent kubeconfig with mode 0600.
func (s *Session) WriteKubeconfig(path, proxyURL, originalContext, namespace string) error {
	b, err := s.Kubeconfig(proxyURL, originalContext, namespace)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// A fresh temp file with mode 0600: os.WriteFile on an existing .tmp
	// file would keep that file's (maybe looser) mode (L7).
	f, err := os.CreateTemp(filepath.Dir(path), ".agent-kubeconfig-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// StateDir is $XDG_STATE_HOME/kube-belay, default ~/.local/state/kube-belay.
func StateDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "kube-belay")
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "kube-belay")
	}
	return filepath.Join(h, ".local", "state", "kube-belay")
}
