package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The environment the hook's children get (review round 5, R5-3): an
// allowlist, not the hook's whole environment. Claude Code's environment
// can carry variables that make a program run code (BASH_ENV runs a file
// in every bash script, DYLD_INSERT_LIBRARIES loads a library, PYTHON*,
// NODE_OPTIONS, …): such a variable reached the person's #!/bin/bash
// credential plugin before consent. Nothing that is not listed here passes.

// childBase are the variables every child keeps.
var childBase = []string{"HOME", "USER", "LOGNAME", "LANG", "LC_*", "TZ", "TERM", "TMPDIR"}

// pluginAllow are what a credential plugin keeps in addition: the
// selectors people's plugins really use (profile, region, credentials,
// the config files outside the agent's folders), the proxy and CA settings
// that decide where your credentials travel (your real kubectl uses them
// too), and KUBERNETES_EXEC_INFO, which client-go sets for the plugin.
var pluginAllow = []string{
	"KUBERNETES_EXEC_INFO",
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_SDK_LOAD_CONFIG", "AWS_CONFIG_FILE",
	"AWS_SHARED_CREDENTIALS_FILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN",
	"AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_STS_REGIONAL_ENDPOINTS", "AWS_CA_BUNDLE",
	"AWS_EC2_METADATA_DISABLED", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS",
	"CLOUDSDK_CONFIG", "CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_CORE_PROJECT", "CLOUDSDK_CORE_ACCOUNT", "CLOUDSDK_PYTHON",
	"GOOGLE_APPLICATION_CREDENTIALS", "USE_GKE_GCLOUD_AUTH_PLUGIN",
	"AZURE_CONFIG_DIR", "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET", "AZURE_FEDERATED_TOKEN_FILE",
	"AZURE_AUTHORITY_HOST", "AAD_SERVICE_PRINCIPAL_CLIENT_ID", "AAD_SERVICE_PRINCIPAL_CLIENT_SECRET", "AAD_LOGIN_METHOD",
	"KUBELOGIN_*",
	"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR",
}

// pathVars are the allowed variables that name a file or folder: when one
// points inside the agent's folders, the hook does not preview.
var pathVars = []string{"KUBECONFIG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CA_BUNDLE",
	"CLOUDSDK_CONFIG", "CLOUDSDK_PYTHON", "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CONFIG_DIR", "AZURE_FEDERATED_TOKEN_FILE",
	"KUBELOGIN_CACHE_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "TMPDIR", "HOME", "KUBECACHEDIR"}

// injectionVars make the hook's own process untrustworthy: they are read
// by the system loader before kube-belay's first instruction, so the hook
// cannot undo them, only refuse.
var injectionVars = []string{"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"}

// differVars make the real command differ from what the preview runs (the
// preview drops them): the hook does not preview while they are set.
// KUBECTL_KUBERC=false is fine (kuberc is off in both).
var differVars = []string{"HELM_NAMESPACE", "HELM_KUBE*", "HELM_DRIVER*", "HELM_POST_RENDERER*", "HELM_MAX_HISTORY", "KUBECTL_*", "KUBERC"}

func matchVar(name string, list []string) bool {
	for _, p := range list {
		if pre, ok := strings.CutSuffix(p, "*"); ok && strings.HasPrefix(name, pre) || name == p {
			return true
		}
	}
	return false
}

// allowEnv keeps from environ the variables in the lists.
func allowEnv(environ []string, lists ...[]string) []string {
	var out []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		for _, l := range lists {
			if matchVar(name, l) {
				out = append(out, kv)
				break
			}
		}
	}
	return out
}

// hookEnvRefusal says why the hook does not preview with this
// environment, or "".
func hookEnvRefusal(cwd string) string {
	if err := agentFoldersErr(cwd); err != nil {
		return err.Error()
	}
	for _, v := range injectionVars {
		if os.Getenv(v) != "" {
			return "Claude Code's environment sets " + v + ", so nothing kube-belay runs can be trusted here (the library is already loaded into kube-belay itself; it cannot undo that)"
		}
	}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if matchVar(name, differVars) && !(name == "KUBECTL_KUBERC" && value == "false") {
			return "your environment sets " + name + ", which the real command would use and this preview would not"
		}
	}
	for _, p := range filepath.SplitList(os.Getenv("KUBECONFIG")) {
		if p != "" && !filepath.IsAbs(p) {
			return "your KUBECONFIG has a relative entry (" + quoted(p, 60) + "), which the real command would read from the folder it runs in"
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, rc := range []string{filepath.Join(home, ".kube", "kuberc")} {
			if st, err := os.Stat(rc); err == nil && st.Size() > 0 {
				return "your " + quoted(rc, 80) + " sets defaults the real kubectl would use and this preview would not"
			}
		}
	}
	for _, v := range pathVars {
		for _, p := range filepath.SplitList(os.Getenv(v)) {
			for _, a := range agentFolders(cwd) {
				if p != "" && insideDir(p, a) {
					return fmt.Sprintf("%s points inside a folder the agent can write (%s)", v, quoted(p, 120))
				}
			}
		}
	}
	// kubectl's discovery cache (review round 6, R6-1): the real kubectl
	// maps the command's words (cm, deploy, a CRD's short name) to resources
	// through it, the preview's kubectl through a fresh one. A cache the
	// agent can write can make `kubectl delete cm x` delete a Namespace
	// while the preview showed a ConfigMap. Such a cache refuses the
	// preview. An honest cache that is older than the cluster's resources
	// (kubectl keeps it up to 6 hours) can still map a name that changed
	// since then differently: the doc says so.
	if why := cacheRefusal(cwd); why != "" {
		return why
	}
	// kube-belay itself, which the hook runs as the token helper and the
	// plugin supervisor.
	if self, err := selfExecutable(); err == nil {
		if real, err := filepath.EvalSymlinks(self); err == nil {
			for _, a := range agentFolders(cwd) {
				if insideDir(self, a) || insideDir(real, a) {
					return "kube-belay itself (" + quoted(real, 120) + ") is inside a folder the agent can write"
				}
			}
		}
	}
	tmp := os.TempDir()
	for _, a := range agentFolders(cwd) {
		if insideDir(tmp, a) {
			return "the temporary folder (" + quoted(tmp, 120) + ") is inside a folder the agent can write"
		}
	}
	if why := privateFolder(tmp); why != "" {
		return "the temporary folder (" + quoted(tmp, 120) + ") " + why
	}
	return ""
}

// kubeCacheDir is the cache folder the real kubectl uses.
func kubeCacheDir() string {
	if d := os.Getenv("KUBECACHEDIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kube", "cache")
}

// cacheRefusal says why kubectl's cache makes the preview untrue, or "".
func cacheRefusal(cwd string) string {
	dir := kubeCacheDir()
	for _, a := range agentFolders(cwd) {
		if insideDir(dir, a) {
			return "kubectl's cache (" + quoted(dir, 120) + ") is in a folder the agent can write: it decides which resource the command's words name for the real kubectl, and the preview cannot use it"
		}
	}
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if _, err := os.Stat(d); err != nil {
			continue
		}
		if why := privateFolder(d); why != "" {
			return "kubectl's cache folder " + quoted(d, 120) + " " + why
		}
	}
	return ""
}
