package scenarios

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/andronaft/kube-belay/internal/policy"
)

const webApp = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: NS}
spec:
  replicas: 3
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: c
          image: ` + img + `
          command: [sh, -c, 'mkdir -p /www && echo ok > /www/index.html && exec httpd -f -p 8080 -h /www']
          readinessProbe: {tcpSocket: {port: 8080}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: NS}
spec: {selector: {app: web}, ports: [{port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: keep, namespace: NS}
data: {a: b}
`

// webPods brings up webApp: on kind the controllers make the ReplicaSet
// and the pods; on envtest the test makes them by hand, owned the same way.
// It returns the dependents of the Deployment by UID.
func (e *Env) webPods(t *testing.T, ns string) map[string]types.UID {
	t.Helper()
	e.apply(t, ns, webApp)
	if e.Kind {
		e.admin(t, "", "-n", ns, "rollout", "status", "deployment/web", "--timeout=120s")
	} else {
		e.fakeOwned(t, ns, "web", 3)
	}
	return dependents(t, e, ns, "web")
}

// fakeOwned makes a ReplicaSet owned by Deployment name and n Running pods
// owned by it, as the controllers would (envtest runs none).
func (e *Env) fakeOwned(t *testing.T, ns, name string, n int) {
	t.Helper()
	d, err := e.CS.AppsV1().Deployments(ns).Get(bg, name, none)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := true
	rsJSON := fmt.Sprintf(`{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"%[1]s-5d4f","namespace":"%[2]s","labels":{"app":"%[1]s"},
"ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"%[1]s","uid":"%[3]s","controller":true}]},
"spec":{"replicas":%[4]d,"selector":{"matchLabels":{"app":"%[1]s"}},"template":{"metadata":{"labels":{"app":"%[1]s"}},"spec":{"containers":[{"name":"c","image":"%[5]s"}]}}}}`,
		name, ns, d.UID, n, img)
	e.admin(t, rsJSON, "create", "-f", "-")
	r, err := e.CS.AppsV1().ReplicaSets(ns).Get(bg, name+"-5d4f", none)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name + "-5d4f-" + string(rune('a'+i)), Labels: map[string]string{"app": name},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: r.Name, UID: r.UID, Controller: &ctrl}}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: img}}}}
		p, err := e.CS.CoreV1().Pods(ns).Create(bg, p, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		p.Status.Phase = corev1.PodRunning
		if _, err := e.CS.CoreV1().Pods(ns).UpdateStatus(bg, p, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

// dependents lists what the garbage collector removes with Deployment
// name: its ReplicaSets and their pods, keyed "Kind ns/name".
func dependents(t *testing.T, e *Env, ns, name string) map[string]types.UID {
	t.Helper()
	d, err := e.CS.AppsV1().Deployments(ns).Get(bg, name, none)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]types.UID{}
	rss, _ := e.CS.AppsV1().ReplicaSets(ns).List(bg, metav1.ListOptions{})
	pods, _ := e.CS.CoreV1().Pods(ns).List(bg, metav1.ListOptions{})
	for _, rs := range rss.Items {
		if !ownedBy(rs.OwnerReferences, d.UID) {
			continue
		}
		out["ReplicaSet "+ns+"/"+rs.Name] = rs.UID
		for _, p := range pods.Items {
			if ownedBy(p.OwnerReferences, rs.UID) {
				out["Pod "+ns+"/"+p.Name] = p.UID
			}
		}
	}
	return out
}

func ownedBy(refs []metav1.OwnerReference, uid types.UID) bool {
	for _, r := range refs {
		if r.UID == uid {
			return true
		}
	}
	return false
}

func keys(m map[string]types.UID) []string {
	var s []string
	for k := range m {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

// Scenario 1: kube-belay's blast radius for `kubectl delete deployment`
// against what the real garbage collector removes.
func TestGCCascadeMatchesBlastRadius(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "e2e-gc")
	real := e.webPods(t, ns)
	if len(real) != 4 {
		t.Fatalf("expected a ReplicaSet and 3 pods, have %v", keys(real))
	}

	ch := e.agentAsync("", "delete", "deployment/web", "-n", ns)
	a := e.B.next(t)
	if a.Blast == nil {
		t.Fatalf("no blast radius:\n%s", prompt(a))
	}
	said := map[string]bool{}
	for _, r := range a.Blast.Objects {
		if r.Kind == "Deployment" && r.Name == "web" {
			continue
		}
		said[r.String()] = true
	}
	var saidList []string
	for k := range said {
		saidList = append(saidList, k)
	}
	sort.Strings(saidList)
	claim(t, "delete deployment/web takes %d object(s) in total: %s; pods %d (running %d); findings %s",
		a.Blast.Total, strings.Join(saidList, ", "), a.Blast.Pods, a.Blast.Running, findingIDs(a))
	hasFinding(t, a, "KB104", "stops 3 pod(s)")
	hasFinding(t, a, "KB105", "Service "+ns+"/web loses all 3 pod(s)")
	for _, k := range keys(real) {
		if !said[k] {
			t.Errorf("the garbage collector will remove %s, the prompt does not list it", k)
		}
	}
	for k := range said {
		if _, ok := real[k]; !ok {
			t.Errorf("the prompt lists %s, which is not a dependent of the Deployment", k)
		}
	}
	if a.Blast.Total != len(real)+1 || a.Blast.Pods != 3 {
		t.Errorf("blast total %d pods %d, cluster has %d dependents", a.Blast.Total, a.Blast.Pods, len(real))
	}
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("approved delete failed: %s", r)
	}

	e.needKind(t, "garbage collector")
	start := time.Now()
	eventually(t, 90*time.Second, "the garbage collector removes the ReplicaSet and the pods", func() (bool, string) {
		var left []string
		for k, uid := range real {
			kind, name, _ := strings.Cut(k, " ")
			_, name, _ = strings.Cut(name, "/")
			var got types.UID
			var err error
			if kind == "ReplicaSet" {
				o, er := e.CS.AppsV1().ReplicaSets(ns).Get(bg, name, none)
				err = er
				if er == nil {
					got = o.UID
				}
			} else {
				o, er := e.CS.CoreV1().Pods(ns).Get(bg, name, none)
				err = er
				if er == nil {
					got = o.UID
				}
			}
			if err == nil && got == uid {
				left = append(left, k)
			} else if err != nil && !notFound(err) {
				left = append(left, k+" ("+err.Error()+")")
			}
		}
		return len(left) == 0, strings.Join(left, ", ")
	})
	saw(t, "the garbage collector removed all %d dependents the prompt listed (%s) in %s", len(real), strings.Join(keys(real), ", "), time.Since(start).Round(time.Second))
	// What the prompt did not list stays.
	if _, err := e.CS.CoreV1().Services(ns).Get(bg, "web", none); err != nil {
		t.Errorf("Service web: %v", err)
	}
	if _, err := e.CS.CoreV1().ConfigMaps(ns).Get(bg, "keep", none); err != nil {
		t.Errorf("ConfigMap keep: %v", err)
	}
	// KB105: the Service really has no pods behind it.
	eventually(t, 30*time.Second, "Service web has no endpoints (KB105)", func() (bool, string) {
		n := readyEndpoints(t, e, ns, "web")
		return n == 0, fmt.Sprintf("ready endpoints: %d", n)
	})
	saw(t, "Service web and ConfigMap keep stayed; Service web has 0 endpoints, as KB105 said")
}
