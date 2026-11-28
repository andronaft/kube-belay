package scenarios

import (
	"fmt"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/policy"
)

const hpaApp = `apiVersion: apps/v1
kind: Deployment
metadata: {name: app, namespace: NS}
spec:
  replicas: 3
  selector: {matchLabels: {app: app}}
  template:
    metadata: {labels: {app: app}}
    spec:
      terminationGracePeriodSeconds: 1
      containers: [{name: c, image: ` + img + `, command: [sleep, "3600"], resources: {requests: {cpu: 10m}}}]
`

const hpa = `apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {name: app, namespace: NS}
spec:
  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: app}
  minReplicas: 1
  maxReplicas: 3
  metrics: [{type: Resource, resource: {name: cpu, target: {type: Utilization, averageUtilization: 80}}}]
`

// Scenario 6: KB120 against the real HPA controller. Lowering maxReplicas
// below the running count is acted on without metrics: the controller
// clamps to maxReplicas before it looks at any metric.
func TestHPAMaxLoweredScalesDown(t *testing.T) {
	e := need(t)
	ns := e.namespace(t, "e2e-hpa")
	e.apply(t, ns, hpaApp)
	if e.Kind {
		e.admin(t, "", "-n", ns, "rollout", "status", "deployment/app", "--timeout=120s")
	}

	ch := e.agentAsync(replaceNS(hpa, ns), "apply", "-f", "-")
	a := e.B.next(t)
	msg := hasFinding(t, a, "KB120", "between 1 and 3", "scales it down")
	claim(t, "create HPA app (1..3): KB120 %q", msg)
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("HPA create: %s", r)
	}

	ch = e.agentAsync("", "patch", "hpa/app", "-n", ns, "--type=merge", "-p", `{"spec":{"maxReplicas":1}}`)
	a = e.B.next(t)
	msg = hasFinding(t, a, "KB120", "between 1 and 1", "before 1 and 3")
	claim(t, "patch HPA app maxReplicas 3 → 1: KB120 %q", msg)
	e.B.answer(a, policy.Allow, "")
	if r := wait(t, ch); r.err != nil {
		t.Fatalf("HPA patch: %s", r)
	}

	e.needKind(t, "HPA controller")
	start := time.Now()
	eventually(t, 90*time.Second, "the HPA controller scales deployment app to 1", func() (bool, string) {
		d, err := e.CS.AppsV1().Deployments(ns).Get(bg, "app", none)
		if err != nil {
			return false, err.Error()
		}
		return *d.Spec.Replicas == 1 && d.Status.Replicas == 1, fmt.Sprintf("spec %d, status %d", *d.Spec.Replicas, d.Status.Replicas)
	})
	saw(t, "the HPA controller scaled deployment app from 3 to 1 replica %s after the approved patch (no request of the agent touched the Deployment)", time.Since(start).Round(time.Second))
}
