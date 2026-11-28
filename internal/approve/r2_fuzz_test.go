package approve

// From the round-2 review's probes: Render, Facts, Diff and the consequence
// rules must not panic on any dry-run answer (a panic in the prompt
// goroutine stops serve). Run:
//   go test -run XXX -fuzz FuzzR2Render -fuzztime 30s ./internal/approve/

import (
	"encoding/json"
	"testing"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/simulate"
)

func FuzzR2Render(f *testing.F) {
	f.Add(`{"kind":"Deployment","spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"a","image":"x"}]}}}}`, `{"kind":"Deployment","spec":{"replicas":"0","template":{"spec":{"containers":[{"name":1}]}}}}`, "deployments", "apps", "patch")
	f.Add(`{"kind":"Service","spec":{"ports":[{"port":80}],"selector":{"a":"b"}}}`, `{"kind":"Service","spec":{"ports":"x","selector":[1]}}`, "services", "", "update")
	f.Add(`{"kind":"ClusterRoleBinding","roleRef":{"name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}`, `{"kind":"ClusterRole","rules":[{"verbs":"*"}],"aggregationRule":7}`, "clusterroles", "rbac.authorization.k8s.io", "create")
	f.Fuzz(func(t *testing.T, before, after, resource, group, verb string) {
		var b, a map[string]any
		if json.Unmarshal([]byte(before), &b) != nil || json.Unmarshal([]byte(after), &a) != nil {
			return
		}
		req := &classify.Request{Method: "PATCH", Verb: verb, Resource: resource, Group: group, Name: "x", Namespace: "n", Class: classify.Write, Body: []byte(after), ContentType: "application/json"}
		sim := &simulate.Simulation{Before: b, After: a}
		ch := consequence.Diff(b, a)
		_ = consequence.HiddenChanges(b, a)
		_ = consequence.SameStored(b, a)
		fs := consequence.Evaluate(&consequence.Input{Req: req, Sim: sim, BoundRole: b}, consequence.Config{})
		ask := &Ask{ID: "#1", Req: req, Sim: sim, Findings: fs, Changes: ch, Peer: "127.0.0.1:1"}
		_ = Render(ask, true)
		_ = Facts(a)
		_ = Keys(ask)
		_ = RenderBatch([]*Ask{ask, ask})
	})
}
