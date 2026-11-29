package cli

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// What `kube-belay preview` lets a client command be. The client runs with
// a kubeconfig that points at kube-belay, and everything here exists so
// that it cannot talk to the cluster any other way: the command must be
// kubectl or helm, its subcommand one kube-belay knows (a plugin is another
// program), and it must not carry a flag that names another kubeconfig,
// server or credential, or one that runs a local program.

// previewClient describes one client.
type previewClient struct {
	// verbs are the subcommands preview runs.
	verbs map[string]bool
	// valueFlags are global flags that take their value as the next
	// argument (to find the subcommand behind them).
	valueFlags map[string]bool
	// forbidden long flags, with why.
	forbidden map[string]string
	// shortValue are the one-letter flags that take a value; forbiddenShort
	// the one-letter flags that are refused.
	shortValue, forbiddenShort string
}

func set(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

const (
	whyElsewhere = "it points the client at another kubeconfig, server or credential, past kube-belay"
	whyIdentity  = "preview runs as you, with your kubeconfig; impersonation is not previewed"
	whyProgram   = "it runs a local program, which a preview must not do"
)

var previewClients = map[string]previewClient{
	"kubectl": {
		verbs: set("apply", "create", "delete", "patch", "replace", "scale", "set", "label", "annotate", "rollout", "autoscale",
			"expose", "taint", "cordon", "uncordon", "drain", "run", "get", "describe", "diff", "auth"),
		valueFlags: set("-n", "--namespace", "-v", "--v", "--request-timeout", "--cache-dir", "--log-flush-frequency", "--profile", "--profile-output"),
		forbidden: map[string]string{
			"--kubeconfig": whyElsewhere, "--server": whyElsewhere, "--context": whyElsewhere, "--cluster": whyElsewhere, "--user": whyElsewhere,
			"--token": whyElsewhere, "--certificate-authority": whyElsewhere, "--client-certificate": whyElsewhere, "--client-key": whyElsewhere,
			"--insecure-skip-tls-verify": whyElsewhere, "--tls-server-name": whyElsewhere, "--username": whyElsewhere, "--password": whyElsewhere,
			"--kuberc": whyElsewhere, "--proxy-url": whyElsewhere,
			"--as": whyIdentity, "--as-group": whyIdentity, "--as-uid": whyIdentity, "--as-user-extra": whyIdentity,
		},
		shortValue: "nflockpLvs", forbiddenShort: "s",
	},
	"helm": {
		verbs: set("install", "upgrade", "uninstall", "delete", "del", "un", "rollback", "test", "status", "list", "ls", "get", "history"),
		valueFlags: set("-n", "--namespace", "--burst-limit", "--qps", "--registry-config", "--repository-cache", "--repository-config",
			"--content-cache", "--color", "--colour"),
		forbidden: map[string]string{
			"--kubeconfig": whyElsewhere, "--kube-apiserver": whyElsewhere, "--kube-context": whyElsewhere, "--kube-token": whyElsewhere,
			"--kube-ca-file": whyElsewhere, "--kube-insecure-skip-tls-verify": whyElsewhere, "--kube-tls-server-name": whyElsewhere,
			"--kube-as-user": whyIdentity, "--kube-as-group": whyIdentity,
			"--post-renderer": whyProgram, "--post-renderer-args": whyProgram,
		},
		shortValue: "nfo",
	},
}

// previewEnvDrop are environment variables the client must not inherit:
// they name another cluster, credential, storage driver or program.
// Prefixes end with "*".
var previewEnvDrop = []string{
	"KUBECONFIG", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT", "KUBECTL_EXTERNAL_DIFF", "KUBECTL_KUBERC", "KUBERC",
	"KUBECTL_PLUGINS_PATH", "KUBE_EDITOR", "HELM_KUBE*", "HELM_DRIVER*", "HELM_NAMESPACE", "HELM_PLUGINS",
}

// previewEnv is the client's environment: the caller's, without the
// variables above, with the kubeconfig that points at kube-belay.
//
// noPlugins is an empty folder: Helm loads its plugins from HELM_PLUGINS,
// and a downloader plugin is a local program Helm runs for a chart
// reference of its scheme (helm-secrets' secrets://, for one), before
// anything is dry-run. Dropping the variable would make Helm use its
// default folder, so it is set to a folder with nothing in it.
func previewEnv(environ []string, kubeconfig, noPlugins string) []string {
	var out []string
next:
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		for _, d := range previewEnvDrop {
			if p, isPrefix := strings.CutSuffix(d, "*"); isPrefix && strings.HasPrefix(name, p) || name == d {
				continue next
			}
		}
		out = append(out, kv)
	}
	// kuberc (kubectl 1.33+) can add default flags to every command, and
	// HELM_DRIVER=sql would make Helm store its releases outside the API.
	return append(out, "KUBECONFIG="+kubeconfig, "KUBECTL_KUBERC=false", "HELM_DRIVER=secret", "HELM_PLUGINS="+noPlugins)
}

// previewCommand checks a client command and returns the client's name
// ("kubectl" or "helm"), its subcommand, the arguments to run it with, and
// a note for the person when kube-belay changed them.
func previewCommand(argv []string) (client, verb string, args []string, note string, err error) {
	if len(argv) == 0 {
		return "", "", nil, "", fmt.Errorf("no command: kube-belay preview -- kubectl delete namespace shop")
	}
	client = filepath.Base(argv[0])
	spec, ok := previewClients[client]
	if !ok {
		return "", "", nil, "", fmt.Errorf("preview runs kubectl or helm, not %q", argv[0])
	}
	args = append([]string{}, argv[1:]...)
	skip := false
	for i, a := range args {
		if a == "--" {
			break // what follows is not a flag (kubectl run … -- cmd)
		}
		if skip {
			skip = false
			continue
		}
		name, _, _ := strings.Cut(a, "=")
		if why, bad := spec.forbidden[name]; bad {
			return "", "", nil, "", fmt.Errorf("%s %s is not allowed in a preview: %s", client, name, why)
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			// A cluster of one-letter flags: booleans, then at most one
			// that takes a value (the rest of the argument, or the next).
			for j, ch := range a[1:] {
				if strings.ContainsRune(spec.forbiddenShort, ch) {
					return "", "", nil, "", fmt.Errorf("%s -%c is not allowed in a preview: %s", client, ch, whyElsewhere)
				}
				if strings.ContainsRune(spec.shortValue, ch) {
					skip = verb == "" && j == len(a)-2 // its value is the next argument
					break
				}
			}
			continue
		}
		if strings.HasPrefix(a, "--") {
			skip = verb == "" && spec.valueFlags[a]
			continue
		}
		if verb == "" {
			verb = a
			_ = i
		}
	}
	if !spec.verbs[verb] {
		var known []string
		for v := range spec.verbs {
			known = append(known, v)
		}
		sort.Strings(known)
		if verb == "" {
			return "", "", nil, "", fmt.Errorf("%s has no subcommand; preview runs: %s", client, strings.Join(known, ", "))
		}
		return "", "", nil, "", fmt.Errorf("preview does not run %s %s (a plugin, an interactive command or one that never writes); it runs: %s", client, verb, strings.Join(known, ", "))
	}
	if client == "kubectl" && verb == "delete" {
		wait := false
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "--wait" || strings.HasPrefix(a, "--wait=") {
				wait = true
			}
		}
		if !wait {
			// Nothing is deleted in a preview, so kubectl would wait for
			// the object to go for ever. The delete request is the same.
			args = insertBeforeDashDash(args, "--wait=false")
			note = "kube-belay added --wait=false: nothing is deleted in a preview, so kubectl would wait for the object to go for ever (the delete request itself is the same)"
		}
	}
	return client, verb, args, note, nil
}

func insertBeforeDashDash(args []string, flag string) []string {
	for i, a := range args {
		if a == "--" {
			return append(append(append([]string{}, args[:i]...), flag), args[i:]...)
		}
	}
	return append(args, flag)
}
