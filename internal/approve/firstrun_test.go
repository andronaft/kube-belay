package approve

import (
	"net/http/httptest"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/simulate"
)

func y(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// A create prompt names the object and the facts that matter.
func TestCreatePromptShowsFacts(t *testing.T) {
	dep := y(t, `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  replicas: 3
  template:
    spec:
      serviceAccountName: deployer
      hostNetwork: true
      containers:
        - name: web
          image: nginx:1.27
          ports: [{containerPort: 80}]
          securityContext: {privileged: true}
      volumes:
        - {name: root, hostPath: {path: /}}
        - {name: creds, secret: {secretName: db-creds}}
`)
	body := `{"apiVersion":"apps/v1","kind":"Deployment"}`
	a := NewAsk("#1")
	a.Req = classify.Classify(httptest.NewRequest("POST", "/apis/apps/v1/namespaces/shop/deployments", strings.NewReader(body)), []byte(body))
	a.Req.CreateName = "web"
	a.Sim = &simulate.Simulation{After: dep}
	out := Render(a, false)
	for _, want := range []string{"CREATE  deployment/web in shop", "replicas: 3", "images: web=nginx:1.27", "service account deployer, ports 80",
		"⚠ container web is privileged", "⚠ hostNetwork: true", "⚠ mounts the node's / (hostPath)", "mounts Secret(s) db-creds"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	svc := y(t, "kind: Service\nmetadata: {name: web}\nspec: {type: LoadBalancer, ports: [{port: 80, targetPort: 8080}], selector: {app: web}}\n")
	if f := strings.Join(Facts(svc), "|"); !strings.Contains(f, "type LoadBalancer, ports 80→8080, selects app=web") {
		t.Error(f)
	}
	sec := y(t, "kind: Secret\nmetadata: {name: s}\ntype: Opaque\ndata: {password: c2VjcmV0}\n")
	if f := strings.Join(Facts(sec), "|"); !strings.Contains(f, "keys: password (values not shown)") || strings.Contains(f, "c2VjcmV0") {
		t.Error(f)
	}
}

func TestHelmNote(t *testing.T) {
	r := classify.Classify(httptest.NewRequest("PUT", "/api/v1/namespaces/default/secrets/sh.helm.release.v1.tiny.v2", nil), []byte("{}"))
	if n := HelmNote(r, nil); !strings.Contains(n, "release tiny, revision 2") {
		t.Fatal(n)
	}
	r = classify.Classify(httptest.NewRequest("GET", "/api/v1/namespaces/default/secrets?labelSelector=owner%3Dhelm", nil), nil)
	if n := HelmNote(r, nil); !strings.Contains(n, "Helm reading its release records") {
		t.Fatal(n)
	}
	r = classify.Classify(httptest.NewRequest("GET", "/api/v1/namespaces/default/secrets/db", nil), nil)
	if HelmNote(r, nil) != "" {
		t.Fatal("not Helm")
	}
}
