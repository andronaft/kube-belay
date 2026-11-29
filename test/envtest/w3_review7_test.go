package envtest

// Wave 3, review round 7 of quiet mode (the confirming round): a quiet
// candidate with a query parameter outside fieldManager, fieldValidation
// and pretty asks (?timeout= got a 504 and a stored write), and what
// passes on real manifests and real ReplicaSet layouts. Adapted from the
// reviewer's probes.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func r7mk(t *testing.T, e *Env, ns, name string, replicas int32) {
	t.Helper()
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "nginx:1.25.3"}}},
			},
		},
	}
	if _, err := e.adminCS.AppsV1().Deployments(ns).Create(context.Background(), d, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// A1: ?timeout= (and any query parameter not known to be safe) asks.
// kubectl --request-timeout sends one.
func TestW3Review7QueryParametersAsk(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r7-timeout")
	r7mk(t, e, ns, "d", 2)
	asked, _ := e.kubectlAnswering(t, false, "", "scale", "deployment/d", "--replicas=3", "--request-timeout=30s", "-n", ns)
	if len(asked) != 1 || !strings.Contains(asked[0].quiet, "query parameter timeout") {
		t.Errorf("asked %v", asked)
	}
	if n := e.replicas(t, ns, "d"); n != 2 {
		t.Errorf("replicas %d", n)
	}
	// kubectl's own fieldManager parameter is fine (another Deployment: the
	// no above blocks d for an hour).
	r7mk(t, e, ns, "d2", 2)
	if asked, r := e.kubectlAnswering(t, true, "", "scale", "deployment/d2", "--replicas=3", "-n", ns); len(asked) != 0 || r.err != nil {
		t.Errorf("plain scale: asked %v %s", asked, r)
	}
}

const r7restricted = `apiVersion: apps/v1
kind: Deployment
metadata: {name: NAME, namespace: NS}
spec:
  replicas: 2
  selector: {matchLabels: {app: NAME}}
  template:
    metadata: {labels: {app: NAME}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 101, fsGroup: 101, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: c
        image: nginx:1.25.3
        ports: [{name: http, containerPort: 8080}]
        resources: {requests: {cpu: 50m, memory: 64Mi}, limits: {memory: 128Mi}}
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}SECCTX}
        readinessProbe: {httpGet: {path: /, port: http}}
        volumeMounts: [{name: tmp, mountPath: /tmp}, {name: conf, mountPath: /etc/nginx/conf.d}]
      volumes: [{name: tmp, emptyDir: {}}, {name: conf, configMap: {name: nginx-conf}}]
`

// What passes on manifests people write: kubectl create deployment, helm
// create's chart, a restricted-profile manifest, a hardened chart's
// (privileged: false, seLinuxOptions: {}).
func TestW3Review7Usefulness(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r7-useful")
	try := func(name, ctr, img string) (bool, bool) {
		i, _ := e.kubectlAnswering(t, false, "", "set", "image", "deployment/"+name, ctr+"="+img, "-n", ns)
		s, _ := e.kubectlAnswering(t, false, "", "scale", "deployment/"+name, "--replicas=3", "-n", ns)
		t.Logf("%-12s image quiet %v (%v) | scale 2 → 3 quiet %v (%v)", name, len(i) == 0, i, len(s) == 0, s)
		return len(i) == 0, len(s) == 0
	}
	e.setup(t, "", "create", "deployment", "kc2", "--image=nginx:1.25.3", "--replicas=2", "-n", ns)
	if img, sc := try("kc2", "nginx", "nginx:1.25.4"); !img || !sc {
		t.Error("kubectl create deployment: want both quiet")
	}
	h, err := os.ReadFile("testdata/w3r7-helm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e.setup(t, strings.ReplaceAll(string(h), "namespace: NS", ""), "apply", "-n", ns, "-f", "-")
	try("rel-hc", "hc", "nginx:1.16.1")
	for name, extra := range map[string]string{"restricted": "", "hardened": ", privileged: false, seLinuxOptions: {}, runAsUser: 1001, runAsGroup: 1001, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}"} {
		e.setup(t, strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(r7restricted, "NAME", name), "NS", ns), "SECCTX", extra), "apply", "-f", "-")
		if img, sc := try(name, "c", "nginx:1.25.4"); !img || !sc {
			t.Errorf("%s: want both quiet", name)
		}
	}
}

// ReplicaSets laid out as the Deployment controller lays them out.
func TestW3Review7ReplicaSets(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3r7-rs")
	mkrs := func(dep, name string, replicas int32, mutate func(*appsv1.ReplicaSet), owner bool) {
		d, err := e.adminCS.AppsV1().Deployments(ns).Get(context.Background(), dep, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tr := true
		rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"app": dep, "pod-template-hash": name}}}
		if owner {
			rs.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: dep, UID: d.UID, Controller: &tr, BlockOwnerDeletion: &tr}}
		}
		rs.Spec.Replicas = &replicas
		rs.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": dep, "pod-template-hash": name}}
		rs.Spec.Template = *d.Spec.Template.DeepCopy()
		rs.Spec.Template.Labels["pod-template-hash"] = name
		if mutate != nil {
			mutate(rs)
		}
		if _, err := e.adminCS.AppsV1().ReplicaSets(ns).Create(context.Background(), rs, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []struct {
		what  string
		rs    func(dep string)
		quiet bool
	}{
		{"equal template, active", func(d string) { mkrs(d, d+"-a", 2, nil, true) }, true},
		{"other image, active", func(d string) {
			mkrs(d, d+"-a", 2, func(r *appsv1.ReplicaSet) { r.Spec.Template.Spec.Containers[0].Image = "nginx:1.25.2" }, true)
		}, false},
		{"equal + an old one at 0", func(d string) {
			mkrs(d, d+"-a", 2, nil, true)
			mkrs(d, d+"-b", 0, func(r *appsv1.ReplicaSet) { r.Spec.Template.Spec.Containers[0].Image = "nginx:1.24.0" }, true)
		}, true},
		{"two active", func(d string) {
			mkrs(d, d+"-a", 1, nil, true)
			mkrs(d, d+"-b", 1, func(r *appsv1.ReplicaSet) { r.Spec.Template.Spec.Containers[0].Image = "nginx:1.24.0" }, true)
		}, false},
		{"an annotation on the running template", func(d string) {
			mkrs(d, d+"-a", 2, func(r *appsv1.ReplicaSet) { r.Spec.Template.Annotations = map[string]string{"x": "y"} }, true)
		}, false},
		{"none yet", func(d string) {}, true},
	} {
		dep := fmt.Sprintf("d%d", i)
		r7mk(t, e, ns, dep, 2)
		c.rs(dep)
		asked, _ := e.kubectlAnswering(t, false, "", "scale", "deployment/"+dep, "--replicas=3", "-n", ns)
		if (len(asked) == 0) != c.quiet {
			t.Errorf("%s: asked %v, want quiet %v", c.what, asked, c.quiet)
		}
	}
}
