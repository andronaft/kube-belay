package approve

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// Round 2, PR D: what the box says about Helm, Secrets and deletes.
func TestR2HelmRelease(t *testing.T) {
	cr := func(method, url string) *classify.Request {
		return classify.Classify(httptest.NewRequest(method, url, nil), nil)
	}
	for _, c := range []struct {
		r       *classify.Request
		obj     map[string]any
		rel     string
		record  bool
		matched bool
	}{
		{cr("GET", "/api/v1/namespaces/demo/secrets?labelSelector=name%3Dweb2%2Cowner%3Dhelm"), nil, "web2", true, true},
		{cr("GET", "/api/v1/namespaces/demo/secrets?labelSelector=owner%3Dhelm"), nil, "", false, false}, // helm list: every release
		{cr("PUT", "/api/v1/namespaces/demo/secrets/sh.helm.release.v1.web2.v1"), nil, "web2", true, true},
		{cr("DELETE", "/api/v1/namespaces/demo/secrets/sh.helm.release.v1.my.app.v12"), nil, "my.app", true, true},
		{cr("PATCH", "/api/v1/namespaces/demo/secrets/db"), nil, "", false, false},
		// An annotated chart object is not Helm's own request (R3-C1).
		{cr("PATCH", "/apis/apps/v1/namespaces/demo/deployments/web2"), map[string]any{"metadata": map[string]any{"annotations": map[string]any{
			"meta.helm.sh/release-name": "web2", "meta.helm.sh/release-namespace": "demo"}}}, "", false, false},
		{cr("GET", "/api/v1/namespaces/demo/secrets?watch=1&labelSelector=name%3Dweb2%2Cowner%3Dhelm"), nil, "", false, false},
		{cr("GET", "/api/v1/namespaces/demo/secrets/sh.helm.release.v1.web2.vX"), nil, "", false, false},
		{cr("PATCH", "/apis/apps/v1/namespaces/demo/deployments/web2"), nil, "", false, false},
	} {
		rel, ns, record, ok := HelmRelease(c.r, c.obj)
		if rel != c.rel || record != c.record || ok != c.matched || ok && ns != "demo" {
			t.Errorf("%s %s?%s: %q %q %v %v", c.r.Method, c.r.Path, c.r.RawQuery, rel, ns, record, ok)
		}
	}
	a := NewAsk("#21")
	a.Req = cr("GET", "/api/v1/namespaces/demo/secrets?labelSelector=name%3Dweb2%2Cowner%3Dhelm")
	a.Req.UserAgent = "Helm/4.3.1"
	a.Peer = "127.0.0.1:60625"
	a.Helm = &HelmListing{Release: "web2", Namespace: "demo", Records: []string{"sh.helm.release.v1.web2.v1"}, Others: []string{"db-creds"}}
	out := Render(a, false)
	for _, want := range []string{
		"What goes to the agent's Helm: the release records of web2 in demo, in full. Helm release records contain the chart's values, which may include passwords; the agent's Helm reads them, and the agent can print them (`helm get values`).",
		"Records now: sh.helm.release.v1.web2.v1",
		"NOT passed on: db-creds (selected too, but not genuine Helm records of web2: kube-belay removes them from the answer).",
		"A yes also lets through, from this connection until it is quiet for 30s, this client's reads of release web2's records in demo, with their values, and its record writes that change only a record's status. A record that changes what Helm manages or runs is asked on its own",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("helm list box lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "model") || strings.Contains(out, "Helm reading its release records") {
		t.Errorf("helm list box:\n%s", out)
	}
	// Genuine records only: name, type and namespace.
	rec := map[string]any{"type": HelmRecordType, "metadata": map[string]any{"name": "sh.helm.release.v1.web2.v3", "namespace": "demo"}}
	if !GenuineHelmRecord(rec, "web2", "demo") || GenuineHelmRecord(rec, "web", "demo") || GenuineHelmRecord(rec, "web2", "prod") {
		t.Error("genuine record check")
	}
	rec["type"] = "Opaque"
	if GenuineHelmRecord(rec, "web2", "demo") {
		t.Error("an Opaque Secret named like a record is not a record")
	}
}

func TestR2SecretAndDeleteTexts(t *testing.T) {
	a := NewAsk("#4")
	a.Req = classify.Classify(httptest.NewRequest("GET", "/api/v1/namespaces/shop/secrets/db", nil), nil)
	a.Req.UserAgent = "kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9"
	out := Render(a, false)
	if strings.Contains(out, "and so into its model's context") || !strings.Contains(out, "whether the agent's model sees them depends on its command") {
		t.Errorf("secret box:\n%s", out)
	}
	if !strings.Contains(out, "─ kubectl/v1.34.1 ─") || strings.Contains(out, "kubernete…") {
		t.Errorf("title user agent:\n%s", out)
	}
	// The namespace delete counts what goes with it as KB101 does.
	d := NewAsk("#13")
	d.Req = classify.Classify(httptest.NewRequest("DELETE", "/api/v1/namespaces/demo", nil), nil)
	d.Sim = &simulate.Simulation{Before: map[string]any{"kind": "Namespace"}, After: map[string]any{"kind": "Namespace"}}
	d.Blast = &blast.Blast{Total: 3, ByKind: map[string]int{"ConfigMap": 1, "Deployment": 1, "Namespace": 1}, Target: blast.Ref{Kind: "Namespace", Name: "demo"}}
	if out := Render(d, false); !strings.Contains(out, "Deleted with it: 2 more object(s) (ConfigMap 1, Deployment 1)") {
		t.Errorf("delete box:\n%s", out)
	}
}
