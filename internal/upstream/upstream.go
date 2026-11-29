// Package upstream loads the human's kubeconfig context and builds the
// transports that carry the real credentials. Only the proxy process holds
// them; the agent never sees them.
package upstream

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// Upstream is one API server with the human's credentials.
type Upstream struct {
	Context   string
	Server    *url.URL
	Namespace string

	Config *rest.Config
	// Transport carries normal requests (HTTP/2 allowed).
	Transport http.RoundTripper
	// Upgrade carries exec, attach and port-forward (HTTP/1.1 only, so the
	// connection can switch protocols).
	Upgrade   http.RoundTripper
	Client    *http.Client
	Dynamic   dynamic.Interface
	Discovery discovery.DiscoveryInterface
}

// Load reads a kubeconfig the way kubectl does: the explicit path, else
// $KUBECONFIG, else ~/.kube/config; the explicit context, else the
// current one.
//
// A path under /dev/fd/ (make try passes the admin kubeconfig as an open
// file descriptor of a file it already deleted, so neither serve's command
// line nor the disk shows it) is read exactly once.
func Load(kubeconfig, context string) (*Upstream, error) {
	return LoadWrapped(kubeconfig, context, nil)
}

// LoadWrapped is Load with every transport to the API server (the proxy's,
// the upgrade one, and those of kube-belay's own dynamic and discovery
// clients) wrapped by each of wrap, the first innermost. preview wraps them
// in a guard that carries reads and dry runs only.
func LoadWrapped(kubeconfig, context string, wrap ...func(http.RoundTripper) http.RoundTripper) (*Upstream, error) {
	return LoadChecked(kubeconfig, context, nil, wrap...)
}

// LoadChecked is LoadWrapped with check called on the kubeconfig before
// anything in it is used: check gets the whole config and the name of the
// context that will be used, may refuse it, and may change it (the Claude
// Code hook pins the context's exec credential plugin to the absolute path
// it checked, and gives it a PATH of its own). Nothing in the kubeconfig
// runs before check returns.
func LoadChecked(kubeconfig, context string, check func(cfg *clientcmdapi.Config, name string) error, wrap ...func(http.RoundTripper) http.RoundTripper) (*Upstream, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: context}
	var cc clientcmd.ClientConfig = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	if n, isFD := strings.CutPrefix(kubeconfig, "/dev/fd/"); isFD {
		b, err := os.ReadFile(kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("reading kubeconfig: %w", err)
		}
		// Close the descriptor itself: on Linux the same OS user can read an
		// open descriptor of a deleted file through /proc/<pid>/fd (R3-M1 of
		// the round-3 review). The credential stays in this process's memory.
		if fd, err := strconv.Atoi(n); err == nil && fd > 2 {
			_ = os.NewFile(uintptr(fd), kubeconfig).Close()
		}
		c, err := clientcmd.Load(b)
		if err != nil {
			return nil, fmt.Errorf("reading kubeconfig: %w", err)
		}
		cc = clientcmd.NewNonInteractiveClientConfig(*c, context, overrides, nil)
	}
	raw, err := cc.RawConfig()
	if err != nil {
		return nil, fmt.Errorf("reading kubeconfig: %w", err)
	}
	name := context
	if name == "" {
		name = raw.CurrentContext
	}
	if name == "" {
		return nil, fmt.Errorf("the kubeconfig has no current context; pass --context")
	}
	if _, ok := raw.Contexts[name]; !ok {
		return nil, fmt.Errorf("context %q is not in the kubeconfig", name)
	}
	if check != nil {
		if err := check(&raw, name); err != nil {
			return nil, err
		}
		cc = clientcmd.NewNonInteractiveClientConfig(raw, name, &clientcmd.ConfigOverrides{CurrentContext: name}, nil)
	}
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("context %q: %w", name, err)
	}
	ns, _, err := cc.Namespace()
	if err != nil {
		ns = ""
	}
	for _, w := range wrap {
		if w != nil {
			cfg.Wrap(w)
		}
	}
	return FromConfig(cfg, name, ns)
}

// FromConfig builds an Upstream from a rest.Config.
func FromConfig(cfg *rest.Config, context, namespace string) (*Upstream, error) {
	cfg = rest.CopyConfig(cfg)
	// kube-belay forwards the agent's own requests; it must not throttle or
	// change them. Its own reads (dry runs, blast radius) are few.
	cfg.QPS, cfg.Burst = 100, 200
	// Warnings on kube-belay's own reads (deprecated APIs found while
	// working out a blast radius) must not print into the approval
	// terminal. The agent's own requests are forwarded raw, warnings included.
	cfg.WarningHandler = rest.NoWarnings{}
	server, err := url.Parse(cfg.Host)
	if err != nil || server.Host == "" {
		// rest.Config.Host may be "host:port" without a scheme.
		server, err = url.Parse("https://" + cfg.Host)
		if err != nil {
			return nil, fmt.Errorf("server URL %q: %w", cfg.Host, err)
		}
	}
	if cfg.APIPath != "" && cfg.APIPath != "/api" {
		return nil, fmt.Errorf("unsupported APIPath %q", cfg.APIPath)
	}
	rt, err := rest.TransportFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("credentials for %q: %w", context, err)
	}
	up, err := upgradeTransport(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Upstream{
		Context: context, Server: server, Namespace: namespace, Config: cfg,
		Transport: rt, Upgrade: up, Client: &http.Client{Transport: rt},
		Dynamic: dyn, Discovery: disc,
	}, nil
}

// upgradeTransport is an HTTP/1.1-only transport with the same TLS and
// authentication as the normal one. This mirrors what client-go does for
// SPDY and WebSocket streams: an upgrade cannot run over HTTP/2.
func upgradeTransport(cfg *rest.Config) (http.RoundTripper, error) {
	tlsCfg, err := rest.TLSConfigFor(cfg)
	if err != nil {
		return nil, err
	}
	base := &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: false}
	if cfg.Proxy != nil {
		base.Proxy = cfg.Proxy
	}
	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
		tlsCfg.NextProtos = []string{"http/1.1"}
		base.TLSClientConfig = tlsCfg
	}
	return rest.HTTPWrappersForConfig(cfg, base)
}
