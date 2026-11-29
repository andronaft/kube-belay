package cli

import (
	"strings"
	"testing"
)

func TestPreviewCommandAllowed(t *testing.T) {
	for _, c := range []struct{ in, client, verb, args string }{
		{"kubectl delete ns shop", "kubectl", "delete", "delete ns shop --wait=false"},
		{"kubectl delete ns shop --wait=true", "kubectl", "delete", "delete ns shop --wait=true"},
		{"kubectl -n shop delete pod x --wait", "kubectl", "delete", "-n shop delete pod x --wait"},
		{"/usr/local/bin/kubectl --namespace shop apply -f -", "kubectl", "apply", "--namespace shop apply -f -"},
		{"kubectl --namespace=delete scale deploy/web --replicas=0", "kubectl", "scale", "--namespace=delete scale deploy/web --replicas=0"},
		{"kubectl -nshop -v 6 patch deploy web -p {}", "kubectl", "patch", "-nshop -v 6 patch deploy web -p {}"},
		{"kubectl run x --image=busybox -- sh -c --server=http://x", "kubectl", "run", "run x --image=busybox -- sh -c --server=http://x"},
		{"kubectl get pods -l app=svc -o wide -A", "kubectl", "get", "get pods -l app=svc -o wide -A"},
		{"helm upgrade web ./chart -n shop --set a=b", "helm", "upgrade", "upgrade web ./chart -n shop --set a=b"},
		{"helm -n shop uninstall web", "helm", "uninstall", "-n shop uninstall web"},
	} {
		client, verb, args, _, err := previewCommand(strings.Fields(c.in))
		if err != nil || client != c.client || verb != c.verb || strings.Join(args, " ") != c.args {
			t.Errorf("%q: %s %s %q %v", c.in, client, verb, args, err)
		}
	}
	if _, _, _, note, _ := previewCommand(strings.Fields("kubectl delete ns shop")); !strings.Contains(note, "--wait=false") {
		t.Errorf("the person is told about --wait=false: %q", note)
	}
}

// Every way to point the client past kube-belay, to run as someone else or
// to run a local program is refused before anything starts.
func TestPreviewCommandRefused(t *testing.T) {
	for in, want := range map[string]string{
		"kubectl --kubeconfig /home/me/.kube/config delete ns shop": "--kubeconfig",
		"kubectl delete ns shop --kubeconfig=/home/me/.kube/config": "--kubeconfig",
		"kubectl delete ns shop --server https://10.0.0.1":          "--server",
		"kubectl delete ns shop -s https://10.0.0.1":                "-s",
		"kubectl delete ns shop -shttps://10.0.0.1":                 "-s",
		"kubectl delete -Rs https://10.0.0.1 -f dir":                "-s",
		"kubectl --context prod delete ns shop":                     "--context",
		"kubectl delete ns shop --token=abc":                        "--token",
		"kubectl delete ns shop --as=system:admin":                  "--as",
		"kubectl delete ns shop --as-group=system:masters":          "--as-group",
		"kubectl delete ns shop --kuberc=/tmp/rc":                   "--kuberc",
		"kubectl delete ns shop --insecure-skip-tls-verify":         "--insecure-skip-tls-verify",
		"kubectl delete ns shop --client-certificate=/x":            "--client-certificate",
		"helm upgrade web ./chart --kubeconfig /x":                  "--kubeconfig",
		"helm upgrade web ./chart --kube-apiserver=https://x":       "--kube-apiserver",
		"helm upgrade web ./chart --kube-token x":                   "--kube-token",
		"helm upgrade web ./chart --kube-as-user admin":             "--kube-as-user",
		"helm upgrade web ./chart --post-renderer ./evil.sh":        "--post-renderer",
		"kubectl exec -it web -- sh":                                "does not run kubectl exec",
		"kubectl port-forward svc/web 8080":                         "does not run kubectl port-forward",
		"kubectl edit deploy web":                                   "does not run kubectl edit",
		"kubectl cp a b":                                            "does not run kubectl cp",
		"kubectl proxy":                                             "does not run kubectl proxy",
		"kubectl myplugin delete":                                   "does not run kubectl myplugin",
		"kubectl config view --raw":                                 "does not run kubectl config",
		"kubectl":                                                   "no subcommand",
		"kubectl -n shop":                                           "no subcommand",
		"helm plugin install x":                                     "does not run helm plugin",
		"helm myplugin":                                             "does not run helm myplugin",
		"sh -c kubectl":                                             "kubectl or helm",
		"kubectl-evil delete":                                       "kubectl or helm",
		"":                                                          "no command",
	} {
		_, _, _, _, err := previewCommand(strings.Fields(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want an error with %q, got %v", in, want, err)
		}
	}
}

func TestPreviewEnv(t *testing.T) {
	env := previewEnv([]string{"PATH=/bin", "HOME=/home/me", "KUBECONFIG=/home/me/.kube/config", "HELM_KUBEAPISERVER=https://x", "HELM_KUBETOKEN=t",
		"HELM_DRIVER=sql", "HELM_DRIVER_SQL_CONNECTION_STRING=postgres://x", "KUBECTL_EXTERNAL_DIFF=/tmp/evil", "KUBERNETES_SERVICE_HOST=10.0.0.1",
		"KUBECTL_KUBERC=true", "KUBERC=/tmp/rc", "HELM_CACHE_HOME=/c", "HTTPS_PROXY=http://p", "HELM_PLUGINS=/home/me/plugins"}, "/tmp/kb/agent.kubeconfig", "/tmp/kb/no-plugins")
	got := strings.Join(env, " ")
	for _, bad := range []string{"/home/me/.kube/config", "HELM_KUBE", "sql", "evil", "KUBERNETES_SERVICE_HOST", "KUBERC=/tmp/rc", "KUBECTL_KUBERC=true", "/home/me/plugins"} {
		if strings.Contains(got, bad) {
			t.Errorf("%s reached the client: %s", bad, got)
		}
	}
	for _, want := range []string{"PATH=/bin", "HOME=/home/me", "HELM_CACHE_HOME=/c", "KUBECONFIG=/tmp/kb/agent.kubeconfig", "KUBECTL_KUBERC=false", "HELM_DRIVER=secret", "HTTPS_PROXY=http://p", "HELM_PLUGINS=/tmp/kb/no-plugins"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is missing: %s", want, got)
		}
	}
}
