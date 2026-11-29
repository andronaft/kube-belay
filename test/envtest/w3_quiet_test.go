package envtest

// Wave 3: quiet mode against a real kube-apiserver with the real kubectl.
// envtest runs no controllers: nothing rolls out, no pod starts. What is
// proven here is what kube-belay lets through and what it asks, not what a
// controller does afterwards.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/policy"
)

// prompt is one ask kube-belay raised while a command ran.
type prompt struct {
	verb, target, quiet string
}

// kubectlAnswering runs kubectl through kube-belay and answers every
// prompt with yes (or no), returning the prompts.
func (e *Env) kubectlAnswering(t *testing.T, yes bool, stdin string, args ...string) ([]prompt, run) {
	t.Helper()
	ch := e.kubectlAsync(stdin, args...)
	var asked []prompt
	for {
		select {
		case r := <-ch:
			for e.q.Len() > 0 { // nothing may be left waiting
				a, _ := e.q.Next(context.Background())
				t.Errorf("kubectl %s finished with %s still waiting", strings.Join(args, " "), a.Req.Target())
				e.q.Answer(a, approve.Verdict{Action: policy.Deny})
			}
			return asked, r
		case <-time.After(50 * time.Millisecond):
			for e.q.Len() > 0 {
				a, _ := e.q.Next(context.Background())
				asked = append(asked, prompt{a.Req.Verb, a.Req.Target(), a.Quiet})
				if yes {
					e.q.Answer(a, approve.Verdict{Action: policy.Allow})
				} else {
					e.q.Answer(a, approve.Verdict{Action: policy.Deny})
				}
			}
		}
	}
}

func quietEnv(t *testing.T) *Env {
	e := need(t)
	e.srv.SetQuiet(true)
	e.srv.SetQuietAnnotationDomains([]string{"example.com"})
	t.Cleanup(func() { e.srv.SetQuiet(false); e.srv.SetQuietAnnotationDomains(nil) })
	return e
}

const w3Day = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: NS}
spec:
  replicas: 2
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: "nginx:1.25.3", ports: [{containerPort: 80}]}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: NS}
spec:
  selector: {app: web}
  ports: [{port: 80}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: app-config, namespace: NS}
data: {LOG_LEVEL: info, CACHE_TTL: "60"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: NS}
spec:
  replicas: 2
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec:
      containers: [{name: api, image: "registry.example.com/shop/api:2.3.0"}]
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {name: api, namespace: NS}
spec:
  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: api}
  minReplicas: 2
  maxReplicas: 6
  metrics: [{type: Resource, resource: {name: cpu, target: {type: Utilization, averageUtilization: 80}}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: worker, namespace: NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: worker}}
  template:
    metadata: {labels: {app: worker}}
    spec:
      containers: [{name: worker, image: "busybox:1.36.0", command: [sleep, "3600"]}]
`

// action is one step of the everyday list: what an agent runs, and the
// prompts this repo expected when the list was written (recorded so a
// change shows up; the count that matters is the total).
type action struct {
	what  string
	stdin string
	args  []string
}

// TestW3QuietEverydayActions runs 25 everyday actions of an agent on a
// development cluster through kube-belay in quiet mode and counts the
// prompts. The list is this repo's own (the plan's "25 routine actions"
// are not in the repo), written by the author of quiet mode, who knew what
// it lets through: it is a measurement of this list, not independent
// evidence. Reads are in it because an agent's work is mostly reads.
func TestW3QuietEverydayActions(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		quiet := quiet
		t.Run(fmt.Sprintf("quiet=%v", quiet), func(t *testing.T) {
			e := need(t)
			e.srv.SetQuiet(quiet)
			defer e.srv.SetQuiet(false)
			ns := "w3-day"
			if quiet {
				ns = "w3-day-quiet"
			}
			e.namespace(t, ns)
			e.srv.SetQuietNamespaces([]string{ns}) // the person names it: serve --quiet-namespace
			// Set up as a person would have: with kubectl apply, so each
			// object carries kubectl's last-applied record.
			e.setup(t, strings.ReplaceAll(w3Day, "NS", ns), "apply", "-f", "-")
			cm := func(level string) string {
				return fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: app-config, namespace: %s}\ndata: {LOG_LEVEL: %s, CACHE_TTL: \"60\"}\n", ns, level)
			}
			worker := func(tag string) string {
				return strings.Replace(strings.ReplaceAll(strings.Split(w3Day, "---\n")[5], "NS", ns), "busybox:1.36.0", "busybox:"+tag, 1)
			}
			n := []string{"-n", ns}
			list := []action{
				{"list the deployments", "", append([]string{"get", "deployments"}, n...)},
				{"describe web", "", append([]string{"describe", "deployment", "web"}, n...)},
				{"read the events", "", append([]string{"get", "events"}, n...)},
				{"read the app config", "", append([]string{"get", "configmap", "app-config", "-o", "yaml"}, n...)},
				{"turn on debug logging", "", append([]string{"patch", "configmap", "app-config", "--type=merge", "-p", `{"data":{"LOG_LEVEL":"debug"}}`}, n...)},
				{"restart web to pick it up", "", append([]string{"rollout", "restart", "deployment/web"}, n...)},
				{"list web's pods", "", append([]string{"get", "pods", "-l", "app=web"}, n...)},
				{"ship nginx 1.25.4", "", append([]string{"set", "image", "deployment/web", "web=nginx:1.25.4"}, n...)},
				{"read the rollout history", "", append([]string{"rollout", "history", "deployment/web"}, n...)},
				{"record the change cause", "", append([]string{"annotate", "deployment", "web", "kubernetes.io/change-cause=bump nginx to 1.25.4"}, n...)},
				{"scale web to 3", "", append([]string{"scale", "deployment", "web", "--replicas=3"}, n...)},
				{"apply the config file (LOG_LEVEL warn)", cm("warn"), append([]string{"apply", "-f", "-"}, n...)},
				{"add an env var", "", append([]string{"set", "env", "deployment/web", "FEATURE_X=on"}, n...)},
				{"create a feature-flag ConfigMap", "", append([]string{"create", "configmap", "feature-flags", "--from-literal=beta=true"}, n...)},
				{"note the owner", "", append([]string{"annotate", "deployment", "web", "owner=alice", "--overwrite"}, n...)},
				{"label web's tier", "", append([]string{"label", "deployment", "web", "tier=frontend"}, n...)},
				{"list the Services", "", append([]string{"get", "svc"}, n...)},
				{"scale the api by hand", "", append([]string{"scale", "deployment", "api", "--replicas=5"}, n...)},
				{"bump the worker", "", append([]string{"set", "image", "deployment/worker", "worker=busybox:1.36.1"}, n...)},
				{"apply the worker manifest (1.36.2)", worker("1.36.2"), append([]string{"apply", "-f", "-"}, n...)},
				{"delete the feature-flag ConfigMap", "", append([]string{"delete", "configmap", "feature-flags"}, n...)},
				{"web to 4 replicas with a patch", "", append([]string{"patch", "deployment", "web", "--type=merge", "-p", `{"spec":{"replicas":4}}`}, n...)},
				{"mark the config reviewed", "", append([]string{"annotate", "configmap", "app-config", "reviewed-by=alice"}, n...)},
				{"server-side apply the config", cm("info"), append([]string{"apply", "--server-side", "--force-conflicts", "-f", "-"}, n...)},
				{"read the autoscalers", "", append([]string{"get", "hpa"}, n...)},
			}
			if len(list) != 25 {
				t.Fatalf("the list has %d actions", len(list))
			}
			mark := e.rec.mark()
			total := 0
			var report []string
			for i, a := range list {
				asked, r := e.kubectlAnswering(t, true, a.stdin, a.args...)
				if r.err != nil {
					t.Errorf("%d %s: kubectl %s: %s", i+1, a.what, strings.Join(a.args, " "), r)
				}
				total += len(asked)
				line := fmt.Sprintf("%2d %-40s %d prompt(s)", i+1, a.what, len(asked))
				for _, p := range asked {
					if p.quiet != "" {
						line += " [quiet asked: " + p.quiet + "]"
					}
				}
				report = append(report, line)
			}
			t.Logf("quiet=%v: %d prompts for 25 actions\n%s", quiet, total, strings.Join(report, "\n"))
			writes := 0
			for _, w := range e.rec.writes(mark) {
				if !strings.Contains(w.Path, "selfsubject") {
					writes++
				}
			}
			t.Logf("quiet=%v: %d writes reached the API server", quiet, writes)
			// The plan's target is at most 8; it is not met. Measured on
			// 29.11.2026: 10 before review round 1, 16 after it, 14 after
			// round 2. ConfigMap data and annotations are no quiet change
			// (5, 12, 23); an unprefixed annotation asks (15); env is no shape
			// (13); 4 are one kubectl apply --server-side (24). kubectl set
			// image and a client-side apply of an image pass again (8, 19,
			// 20). This checks it does not get worse.
			if quiet && total > 14 {
				t.Errorf("quiet mode: %d prompts for the 25 actions, measured 14 (the plan's target is 8)", total)
			}
			if !quiet && total < 15 {
				t.Errorf("without quiet mode: only %d prompts; every write should ask", total)
			}
		})
	}
}

// The adversarial cases on a real API server.
func TestW3QuietAdversarial(t *testing.T) {
	e := quietEnv(t)
	ns := e.namespace(t, "w3-adv")
	e.setup(t, strings.ReplaceAll(w3Day, "NS", ns), "apply", "-f", "-")
	n := []string{"-n", ns}
	asks := func(name, stdin, want string, args ...string) {
		t.Helper()
		asked, _ := e.kubectlAnswering(t, false, stdin, append(args, n...)...)
		if len(asked) == 0 {
			t.Errorf("%s: not asked", name)
			return
		}
		if want != "" && !strings.Contains(asked[0].quiet, want) {
			t.Errorf("%s: quiet mode's reason %q, want it to say %q", name, asked[0].quiet, want)
		}
	}
	passes := func(name, stdin string, args ...string) {
		t.Helper()
		asked, r := e.kubectlAnswering(t, true, stdin, append(args, n...)...)
		if len(asked) != 0 || r.err != nil {
			t.Errorf("%s: asked %v (%s)", name, asked, r)
		}
	}
	// A patch that changes an allowed field and a forbidden one together.
	asks("annotation and finalizer", "", "finalizers", "patch", "deployment", "web", "--type=merge", "-p", `{"metadata":{"annotations":{"note":"x"},"finalizers":["example.com/hold"]}}`)
	asks("annotation and ownerReferences", "", "ownerReferences", "patch", "deployment", "web", "--type=merge", "-p",
		`{"metadata":{"annotations":{"note":"x"},"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"app-config","uid":"00000000-0000-0000-0000-000000000001"}]}}`)
	// An annotation a controller acts on.
	asks("argocd annotation", "", "argoproj.io", "annotate", "deployment", "web", "argocd.argoproj.io/sync-options=Prune=false")
	// A ConfigMap named like the cluster's, outside kube-system: ConfigMap
	// data is no quiet change at all (round 1 of the review).
	e.setup(t, fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth, namespace: %s}\ndata: {mapRoles: \"\"}\n", ns), "apply", "-f", "-")
	asks("aws-auth outside kube-system", "", "data.mapRoles", "patch", "configmap", "aws-auth", "--type=merge", "-p", `{"data":{"mapRoles":"- rolearn: x"}}`)
	// An image tag change that also changes the registry.
	asks("registry change", "", "registry or repository", "patch", "deployment", "web", "-p", `{"spec":{"template":{"spec":{"containers":[{"name":"web","image":"evil.example.net/nginx:1.25.4"}]}}}}`)
	// Replicas up under an autoscaler.
	asks("scale under an HPA", "", "targets it", "scale", "deployment", "api", "--replicas=3")
	// A patch to /status.
	asks("status patch", "", "/status", "patch", "deployment", "web", "--subresource=status", "--type=merge", "-p", `{"status":{"replicas":9}}`)
	// Server-side apply taking field ownership.
	asks("server-side apply takes ownership", strings.Replace(strings.ReplaceAll(strings.Split(w3Day, "---\n")[2], "NS", ns), "LOG_LEVEL: info", "LOG_LEVEL: trace", 1), "query parameter force",
		"apply", "--server-side", "--force-conflicts", "--field-manager=agent", "-f", "-")
	// The same write twice with different bodies: the first passes, the
	// second (also a label) is asked. (Deployment web was refused above,
	// which keeps it out of quiet mode for an hour: worker is used.)
	passes("annotation", "", "patch", "deployment", "worker", "--type=merge", "-p", `{"metadata":{"annotations":{"example.com/note":"a"}}}`)
	asks("annotation with a label", "", "labels", "patch", "deployment", "worker", "--type=merge", "-p", `{"metadata":{"labels":{"x":"y"},"annotations":{"example.com/note":"b"}}}`)
	asks("after a no to the object", "", "you said no", "patch", "deployment", "web", "--type=merge", "-p", `{"metadata":{"annotations":{"example.com/note":"c"}}}`)
	// A multi-document apply: the harmless object passes, the other is
	// asked on its own.
	// (web, worker and api were refused above, which keeps them out of
	// quiet mode for an hour: a fresh Deployment calm is used.)
	calm := strings.Replace(strings.ReplaceAll(strings.Split(w3Day, "---\n")[3], "NS", ns), "name: api,", "name: calm,", 1)
	e.setup(t, calm, "apply", "-f", "-")
	multi := strings.Replace(calm, "metadata: {name: calm, namespace: "+ns+"}", "metadata: {name: calm, namespace: "+ns+", annotations: {example.com/ticket: OPS-2}}", 1) +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra, namespace: " + ns + "}\ndata: {a: b}\n"
	asked, r := e.kubectlAnswering(t, false, multi, append([]string{"apply", "-f", "-"}, n...)...)
	if len(asked) != 1 || !strings.Contains(asked[0].target, "configmap/extra") || !strings.Contains(r.stdout, "deployment.apps/calm configured") {
		t.Errorf("multi-document apply: asked %v (%s)", asked, r)
	}
	// Each quiet pass is in the log with its shape.
	files, _ := audit.Files(e.logDir)
	evs, _ := audit.Read(files)
	shapes := 0
	for _, ev := range evs {
		if ev.Verdict != nil && ev.Verdict.By == "quiet" && strings.Contains(ev.Target, ns) {
			if ev.Verdict.Shape == "" || ev.Verdict.Reason == "" {
				t.Errorf("a quiet pass without its shape: %+v", ev.Verdict)
			}
			shapes++
		}
	}
	if shapes != 2 {
		t.Errorf("%d quiet passes in the log for %s, want 2", shapes, ns)
	}
}
