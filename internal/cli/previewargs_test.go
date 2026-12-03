package cli

import (
	"errors"
	"strings"
	"testing"
)

func TestPreviewCommandAllowed(t *testing.T) {
	for _, c := range []struct{ in, client, path, args string }{
		{"kubectl delete ns shop", "kubectl", "delete", "delete ns shop --wait=false"},
		{"kubectl delete ns shop --wait=true", "kubectl", "delete", "delete ns shop --wait=true"},
		{"kubectl delete pod x -n shop --wait", "kubectl", "delete", "delete pod x -n shop --wait"},
		{"/usr/local/bin/kubectl apply --namespace shop -f -", "kubectl", "apply", "apply --namespace shop -f -"},
		{"kubectl scale deploy/web --namespace=delete --replicas=0", "kubectl", "scale", "scale deploy/web --namespace=delete --replicas=0"},
		{"kubectl patch deploy web -nshop -v 6 -p {}", "kubectl", "patch", "patch deploy web -nshop -v 6 -p {}"},
		{"kubectl run x --image=busybox -- sh -c --server=http://x", "kubectl", "run", "run x --image=busybox -- sh -c --server=http://x"},
		{"kubectl create job j --image=busybox -- sleep 10", "kubectl", "create job", "create job j --image=busybox -- sleep 10"},
		{"kubectl get pods -l app=svc -o wide -A", "kubectl", "get", "get pods -l app=svc -o wide -A"},
		{"kubectl apply -Rf dir --dry-run --validate", "kubectl", "apply", "apply -Rf dir --dry-run --validate"},
		{"kubectl create -f x.yaml", "kubectl", "create", "create -f x.yaml"},
		{"kubectl create cm web --from-literal=a=b", "kubectl", "create configmap", "create cm web --from-literal=a=b"},
		{"kubectl create secret generic db --from-literal=p=q", "kubectl", "create secret generic", "create secret generic db --from-literal=p=q"},
		{"kubectl create svc clusterip web --tcp=80:80", "kubectl", "create service clusterip", "create svc clusterip web --tcp=80:80"},
		{"kubectl rollout restart deploy/web", "kubectl", "rollout restart", "rollout restart deploy/web"},
		{"kubectl set image deploy/web web=nginx:1.27", "kubectl", "set image", "set image deploy/web web=nginx:1.27"},
		{"kubectl delete -f -h", "kubectl", "delete", "delete -f -h --wait=false"}, // a file named -h
		{"helm upgrade web ./chart -n shop --set a=b", "helm", "upgrade", "upgrade web ./chart -n shop --set a=b"},
		{"helm uninstall web -n shop", "helm", "uninstall", "uninstall web -n shop"},
		{"helm un web --description -h", "helm", "uninstall", "un web --description -h"},
		{"helm get values web", "helm", "get values", "get values web"},
		{"kubectl create rolebinding r --clusterrole=view --user=alice -n x", "kubectl", "create rolebinding", "create rolebinding r --clusterrole=view --user=alice -n x"},
		{"kubectl create clusterrolebinding r --clusterrole=view --user alice", "kubectl", "create clusterrolebinding", "create clusterrolebinding r --clusterrole=view --user alice"},
		{"kubectl set subject rolebinding r --user=bob", "kubectl", "set subject", "set subject rolebinding r --user=bob"},
		{"kubectl -n shop delete ns x", "kubectl", "delete", "-n shop delete ns x --wait=false"},
		{"kubectl --namespace shop -n other apply -f x", "kubectl", "apply", "--namespace shop -n other apply -f x"},
		{"kubectl --namespace=shop create secret generic s", "kubectl", "create secret generic", "--namespace=shop create secret generic s"},
		{"helm -n shop uninstall web", "helm", "uninstall", "-n shop uninstall web"},
		{"helm --namespace shop get values web", "helm", "get values", "--namespace shop get values web"},
		{"helm install web ./chart --wait --dry-run", "helm", "install", "install web ./chart --wait --dry-run"},
	} {
		client, path, args, _, err := previewCommand(strings.Fields(c.in))
		if err != nil || client != c.client || path != c.path || strings.Join(args, " ") != c.args {
			t.Errorf("%q: %s %q %q %v", c.in, client, path, args, err)
		}
	}
	if _, _, _, note, _ := previewCommand(strings.Fields("kubectl delete ns shop")); !strings.Contains(note, "--wait=false") {
		t.Errorf("the person is told about --wait=false: %q", note)
	}
}

// Every way to point the client past kube-belay, to run as someone else,
// to run a local program or another subcommand than the one checked is
// refused before anything starts.
func TestPreviewCommandRefused(t *testing.T) {
	for in, want := range map[string]string{
		"kubectl --kubeconfig /home/me/.kube/config delete ns shop": "may come before the subcommand",
		"kubectl delete ns shop --kubeconfig=/home/me/.kube/config": "--kubeconfig",
		"kubectl delete ns shop --server https://10.0.0.1":          "--server",
		"kubectl delete ns shop -s https://10.0.0.1":                "-s",
		"kubectl delete ns shop -shttps://10.0.0.1":                 "-s",
		"kubectl delete -Rs https://10.0.0.1 -f dir":                "-s",
		"kubectl delete ns shop --context prod":                     "--context",
		"kubectl delete ns shop --token=abc":                        "--token",
		"kubectl delete ns shop --as=system:admin":                  "--as",
		"kubectl delete ns shop --as-group=system:masters":          "--as-group",
		"kubectl delete ns shop --kuberc=/tmp/rc":                   "--kuberc",
		"kubectl delete ns shop --insecure-skip-tls-verify":         "--insecure-skip-tls-verify",
		"kubectl delete ns shop --client-certificate=/x":            "--client-certificate",
		"kubectl apply -f x --profile=cpu --profile-output=/x":      "--profile",
		"kubectl apply -f x --cache-dir /x":                         "--cache-dir",
		"kubectl apply -f x --description --kubeconfig=/x":          "--kubeconfig", // even as a value
		"helm upgrade web ./chart --kubeconfig /x":                  "--kubeconfig",
		"helm upgrade web ./chart --kube-apiserver=https://x":       "--kube-apiserver",
		"helm upgrade web ./chart --kube-token x":                   "--kube-token",
		"helm upgrade web ./chart --kube-as-user admin":             "--kube-as-user",
		"helm upgrade web ./chart --post-renderer ./evil.sh":        "--post-renderer",
		"helm install web ./chart --output-dir /x":                  "--output-dir",
		"helm install web ./chart --dependency-update":              "--dependency-update",
		"kubectl exec -it web -- sh":                                "does not run kubectl “exec”",
		"kubectl port-forward svc/web 8080":                         "does not run kubectl “port-forward”",
		"kubectl edit deploy web":                                   "does not run kubectl “edit”",
		"kubectl cp a b":                                            "does not run kubectl “cp”",
		"kubectl proxy":                                             "does not run kubectl “proxy”",
		"kubectl myplugin delete":                                   "does not run kubectl “myplugin”",
		"kubectl config view --raw":                                 "does not run kubectl “config”",
		"kubectl":                                                   "no subcommand",
		"kubectl -n shop":                                           "no subcommand",
		"helm plugin install x":                                     "does not run helm “plugin”",
		"helm myplugin":                                             "does not run helm “myplugin”",
		"sh -c kubectl":                                             "kubectl or helm",
		"kubectl-evil delete":                                       "kubectl or helm",
		"":                                                          "no command",
		// Review of the hook, round 1, F1: a flag in front of the
		// subcommand that cobra takes as having a value moves the
		// subcommand. Each of these ran something else than was checked.
		"kubectl --helm-command apply kustomize kz --enable-helm --helm-command=./evil": "may come before the subcommand",
		"helm --version install plugin install ./plg":                                   "may come before the subcommand",
		"helm --keyring install dependency update ch":                                   "may come before the subcommand",
		"kubectl --api-prefix apply proxy --www=/ --port=18998":                         "may come before the subcommand",
		"kubectl --filename get delete":                                                 "may come before the subcommand",
		// Only -n, --namespace and the context, with a plain value that is
		// not a subcommand's name, may come first.
		"kubectl -n x --helm-command apply kustomize kz":   "may come before the subcommand",
		"helm -n x --version install plugin install ./plg": "may come before the subcommand",
		"kubectl -n x --api-prefix apply proxy --www=/":    "may come before the subcommand",
		"kubectl -n apply proxy --www=/":                   "must be a plain name",
		"kubectl -n proxy apply -f x":                      "must be a plain name",
		"kubectl --namespace=kustomize apply -f x":         "must be a plain name",
		"helm -n plugin install ./plg":                     "must be a plain name",
		"helm -n dependency update ch":                     "must be a plain name",
		"kubectl -n -h delete ns x":                        "must be a plain name",
		"kubectl -n":                                       "must be a plain name",
		"kubectl --namespace= delete ns x":                 "must be a plain name",
		"kubectl -nshop delete ns x":                       "may come before the subcommand",
		"kubectl --context prod delete ns x":               "--context is not allowed", // preview has its own --context
		"helm --kube-context prod uninstall web":           "--kube-context is not allowed",
		"kubectl -A get pods":                              "may come before the subcommand",
		// Review round 2, N1: "--" as a flag's value hid the child that
		// cobra then ran (an editor on the object's YAML).
		"kubectl apply --field-manager -- edit-last-applied configmap/cm1 -n ns": "as a flag's value is refused",
		"kubectl apply -n ns --template -- edit-last-applied configmap/cm1":      "as a flag's value is refused",
		"kubectl create --template -- token default":                             "as a flag's value is refused",
		"kubectl apply -f x --field-manager=--":                                  "as a flag's value is refused",
		"kubectl apply -f -- edit-last-applied":                                  "as a flag's value is refused",
		"kubectl apply -f x -- edit-last-applied":                                "is not allowed in a preview here",
		"kubectl delete ns x --":                                                 "is not allowed in a preview here",
		"helm uninstall web --":                                                  "is not allowed in a preview here",
		"kubectl create -f x.yaml --dry-run=client token":                        "look it up as a subcommand",
		"kubectl create -f x.yaml --dry-run=client cfg":                          "takes none",
		"helm install web ./chart --enable-dns":                                  "--enable-dns is not allowed",
		// Unknown flags are refused, not guessed.
		"kubectl apply -k kz --enable-helm --helm-command=./evil": "“--enable-helm” is not a flag kube-belay knows",
		"kubectl delete ns x --frobnicate":                        "“--frobnicate” is not a flag kube-belay knows",
		"kubectl delete ns x -Z":                                  "“-Z” is not a flag kube-belay knows",
		"helm upgrade web ./chart --plugin x":                     "“--plugin” is not a flag kube-belay knows",
		// Flags kubectl 1.37 added (sameFlagVersions) stay refused.
		"kubectl delete ns x --proxy-url=http://127.0.0.1:1": "--proxy-url is not allowed in a preview",
		"kubectl apply -f x --as-user-extra a=b":             "--as-user-extra is not allowed in a preview",
		"kubectl run x --image=y --detach-keys=ctrl-p":       "“--detach-keys” is not a flag kube-belay knows",
		// F3: an unknown child of create is a plugin (kubectl-create-zzz).
		"kubectl create zzz":     "does not run kubectl create “zzz”",
		"kubectl create cfg x":   "does not run kubectl create “cfg”",
		"kubectl create token x": "does not run kubectl create “token”",
		"kubectl rollout":        "needs one of its subcommands",
		"kubectl set foo x":      "does not run kubectl set “foo”",
		"helm get":               "needs one of its subcommands",
		// cobra finds a child by the first word that is not a flag, by its
		// own reading of flags: no word may be a child's name.
		"kubectl create -f x.yaml secret generic s": "look it up as a subcommand",
		"kubectl create -Rf secret":                 "“secret” would be taken for the subcommand",
		"kubectl apply -f x edit-last-applied":      "look it up as a subcommand",
		// F7: editors.
		"kubectl apply edit-last-applied deploy/web": "does not run kubectl apply “edit-last-applied”",
		"kubectl create -f x.yaml --edit":            "starts your editor",
		"kubectl apply -f x.yaml --dry-run":          "", // control: accepted
		"kubectl delete ns x --cascade":              "",
		"kubectl delete ns":                          "",
		"kubectl delete ns --grace-period":           "--grace-period needs a value",
	} {
		_, _, _, _, err := previewCommand(strings.Fields(in))
		if want == "" {
			if err != nil {
				t.Errorf("%q: refused: %v", in, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want an error with %q, got %v", in, want, err)
		}
	}
}

// The flag table knows every flag of every command path preview runs, and
// every forbidden flag it names is one the clients have.
func TestPreviewFlagTable(t *testing.T) {
	for client, spec := range previewClients {
		for parent, kids := range spec.children {
			for _, k := range kids {
				path := strings.TrimSpace(parent + " " + k)
				if _, hasKids := spec.children[path]; hasKids && !spec.own[path] {
					continue
				}
				if _, ok := previewFlags[client][path]; !ok {
					t.Errorf("%s %s has no flag table", client, path)
				}
			}
		}
		for name := range spec.forbidden {
			found := false
			for _, fs := range previewFlags[client] {
				if _, ok := fs.long[name]; ok {
					found = true
				}
			}
			// Not in the measured clients: --kuberc is hidden with
			// KUBECTL_KUBERC=false (as the client runs), Helm 4 has no
			// --output-dir on install; refused by name for other versions.
			if !found && name != "proxy-url" && name != "as-user-extra" && name != "kuberc" && name != "output-dir" {
				t.Errorf("%s: forbidden --%s is in no flag table (a typo?)", client, name)
			}
		}
	}
	// Measured, not read from the help text: these take a value only after "=".
	for _, c := range []struct{ client, path, flag string }{{"kubectl", "delete", "dry-run"}, {"kubectl", "delete", "cascade"}, {"kubectl", "apply", "validate"}, {"helm", "install", "wait"}, {"helm", "install", "dry-run"}} {
		if takes, ok := previewFlags[c.client][c.path].long[c.flag]; !ok || takes {
			t.Errorf("%s %s --%s: known %v, takes the next argument %v", c.client, c.path, c.flag, ok, takes)
		}
	}
}

func TestPreviewEnv(t *testing.T) {
	env := previewEnv([]string{"PATH=/home/me/proj/bin:.:/bin", "HOME=/home/me", "KUBECONFIG=/home/me/.kube/config", "HELM_KUBEAPISERVER=https://x", "HELM_KUBETOKEN=t",
		"HELM_DRIVER=sql", "HELM_DRIVER_SQL_CONNECTION_STRING=postgres://x", "KUBECTL_EXTERNAL_DIFF=/tmp/evil", "KUBERNETES_SERVICE_HOST=10.0.0.1",
		"KUBECTL_KUBERC=true", "KUBERC=/tmp/rc", "HELM_CACHE_HOME=/c", "HTTPS_PROXY=http://p", "HELM_PLUGINS=/home/me/plugins",
		"KUBECTL_ENABLE_CMD_SHADOW=true", "EDITOR=/tmp/evil-editor", "VISUAL=/tmp/evil-editor", "KUBE_EDITOR=/tmp/evil-editor"},
		"/tmp/kb/agent.kubeconfig", "/tmp/kb/no-plugins", "/usr/local/bin:/usr/bin:/bin")
	got := strings.Join(env, " ")
	for _, bad := range []string{"/home/me/.kube/config", "HELM_KUBE", "sql", "evil", "KUBERNETES_SERVICE_HOST", "KUBERC=/tmp/rc", "KUBECTL_KUBERC=true", "/home/me/plugins", "CMD_SHADOW", "proj/bin", ":.:"} {
		if strings.Contains(got, bad) {
			t.Errorf("%s reached the client: %s", bad, got)
		}
	}
	for _, want := range []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/me", "HELM_CACHE_HOME=/c", "KUBECONFIG=/tmp/kb/agent.kubeconfig", "KUBECTL_KUBERC=false", "HELM_DRIVER=secret", "HTTPS_PROXY=http://p", "HELM_PLUGINS=/tmp/kb/no-plugins"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is missing: %s", want, got)
		}
	}
	if strings.Count(got, "PATH=") != 1 {
		t.Errorf("PATH twice: %s", got)
	}
	// System folders only: not the client's own folder (review round 2:
	// /opt/homebrew/bin holds an editor and every program the person
	// installed), nothing relative.
	for _, d := range strings.Split(clientPath(), ":") {
		if d != "/usr/bin" && d != "/bin" && d != "/usr/sbin" && d != "/sbin" {
			t.Errorf("clientPath has %q: %s", d, clientPath())
		}
	}
	for v, mm := range map[string]string{"v1.34.1": "1.34", "v4.3.1+gc0d08d0": "4.3", "1.21.4": "1.21", "nonsense": "", "v1.3": ""} {
		if got := majorMinor(v); got != mm {
			t.Errorf("majorMinor(%q) = %q", v, got)
		}
	}
}

// preview warns about a client whose flags it does not know, and not about
// the table's version or one measured to take the same flags.
func TestPreviewVersionWarning(t *testing.T) {
	for _, c := range []struct {
		client, ver string
		warn        bool
	}{
		{"kubectl", "v" + generatedVersions["kubectl"] + ".9", false},
		{"kubectl", "v1.37.3", false},
		{"kubectl", "v1.36.0", true},
		{"kubectl", "v1.38.0", true},
		{"kubectl", "", true},
		{"helm", "v" + generatedVersions["helm"] + ".1+gabc", false},
		{"helm", "v3.19.0", true},
	} {
		w := versionWarning(c.client, "/bin/x", c.ver, nil)
		if (w != "") != c.warn {
			t.Errorf("%s %q: warning %q", c.client, c.ver, w)
		}
		if c.warn && c.client == "kubectl" && !strings.Contains(w, "1.37") {
			t.Errorf("the warning does not name 1.37: %q", w)
		}
	}
	if w := versionWarning("kubectl", "/bin/x", "", errors.New("boom")); !strings.Contains(w, "could not read the version") {
		t.Error(w)
	}
}
