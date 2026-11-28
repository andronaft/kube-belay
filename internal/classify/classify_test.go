package classify

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		method, url string
		headers     map[string]string
		verb        string
		group, res  string
		sub, ns     string
		name        string
		class       Class
	}{
		{"GET", "/api", nil, "get", "", "", "", "", "", Discovery},
		{"GET", "/apis/apps/v1", nil, "get", "apps", "", "", "", "", Discovery},
		{"GET", "/openapi/v3/apis/apps/v1", nil, "get", "", "", "", "", "", Discovery},
		{"GET", "/version", nil, "get", "", "", "", "", "", Discovery},
		{"GET", "/api/v1/namespaces/shop/pods", nil, "list", "", "pods", "", "shop", "", Read},
		{"GET", "/api/v1/namespaces/shop/pods?watch=true", nil, "watch", "", "pods", "", "shop", "", Read},
		{"GET", "/api/v1/watch/namespaces/shop/pods", nil, "watch", "", "pods", "", "shop", "", Read},
		{"GET", "/api/v1/namespaces/shop/pods/web-1/log?follow=true", nil, "get", "", "pods", "log", "shop", "web-1", Read},
		{"GET", "/api/v1/namespaces/shop/secrets/db", nil, "get", "", "secrets", "", "shop", "db", SensitiveRead},
		{"GET", "/api/v1/secrets", nil, "list", "", "secrets", "", "", "", SensitiveRead},
		{"GET", "/api/v1/namespaces/shop", nil, "get", "", "namespaces", "", "", "shop", Read},
		{"DELETE", "/api/v1/namespaces/shop", nil, "delete", "", "namespaces", "", "", "shop", Write},
		{"PUT", "/api/v1/namespaces/shop/finalize", nil, "update", "", "namespaces", "finalize", "", "shop", Write},
		{"PUT", "/api/v1/namespaces/shop/status", nil, "update", "", "namespaces", "status", "", "shop", Write},
		{"POST", "/apis/apps/v1/namespaces/shop/deployments", nil, "create", "apps", "deployments", "", "shop", "", Write},
		{"PATCH", "/apis/apps/v1/namespaces/shop/deployments/web", nil, "patch", "apps", "deployments", "", "shop", "web", Write},
		{"PATCH", "/apis/apps/v1/namespaces/shop/deployments/web/scale", nil, "patch", "apps", "deployments", "scale", "shop", "web", Write},
		{"PUT", "/apis/apps/v1/namespaces/shop/deployments/web/status", nil, "update", "apps", "deployments", "status", "shop", "web", Write},
		{"DELETE", "/api/v1/namespaces/shop/pods?labelSelector=app%3Dweb", nil, "deletecollection", "", "pods", "", "shop", "", Write},
		{"PATCH", "/apis/apps/v1/namespaces/shop/deployments/web?dryRun=All", nil, "patch", "apps", "deployments", "", "shop", "web", DryRun},
		{"POST", "/api/v1/namespaces/shop/pods/web-1/exec?command=rm&command=-rf&command=%2Fdata", nil, "exec", "", "pods", "exec", "shop", "web-1", Connect},
		{"GET", "/api/v1/namespaces/shop/pods/web-1/exec?command=sh", nil, "exec", "", "pods", "exec", "shop", "web-1", Connect},
		{"POST", "/api/v1/namespaces/shop/pods/web-1/portforward?ports=5432", nil, "portforward", "", "pods", "portforward", "shop", "web-1", Connect},
		{"POST", "/api/v1/namespaces/shop/pods/web-1/attach", nil, "attach", "", "pods", "attach", "shop", "web-1", Connect},
		{"GET", "/api/v1/nodes/node-1/proxy/configz", nil, "proxy", "", "nodes", "proxy", "", "node-1", Connect},
		{"GET", "/api/v1/namespaces/shop/services/web:80/proxy/", nil, "proxy", "", "services", "proxy", "shop", "web:80", Connect},
		{"PATCH", "/api/v1/namespaces/shop/pods/web-1/ephemeralcontainers", nil, "ephemeralcontainers", "", "pods", "ephemeralcontainers", "shop", "web-1", Connect},
		{"POST", "/api/v1/namespaces/shop/serviceaccounts/default/token", nil, "create", "", "serviceaccounts", "token", "shop", "default", Credential},
		{"POST", "/apis/certificates.k8s.io/v1/certificatesigningrequests", nil, "create", "certificates.k8s.io", "certificatesigningrequests", "", "", "", Credential},
		{"PUT", "/apis/certificates.k8s.io/v1/certificatesigningrequests/x/approval", nil, "update", "certificates.k8s.io", "certificatesigningrequests", "approval", "", "x", Credential},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", nil, "create", "authorization.k8s.io", "selfsubjectaccessreviews", "", "", "", Review},
		{"GET", "/api/v1/namespaces/shop/pods", map[string]string{"Impersonate-User": "admin"}, "list", "", "pods", "", "shop", "", Impersonation},
		{"GET", "/api/v1/pods", map[string]string{"Impersonate-Extra-Scopes": "x"}, "list", "", "pods", "", "", "", Impersonation},
		{"POST", "/version", nil, "create", "", "", "", "", "", Unknown},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.url, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.url, nil)
			for k, v := range c.headers {
				r.Header.Set(k, v)
			}
			got := Classify(r, nil)
			if got.Verb != c.verb || got.Group != c.group || got.Resource != c.res || got.Subresource != c.sub ||
				got.Namespace != c.ns || got.Name != c.name || got.Class != c.class {
				t.Errorf("got verb=%q group=%q res=%q sub=%q ns=%q name=%q class=%q", got.Verb, got.Group, got.Resource,
					got.Subresource, got.Namespace, got.Name, got.Class)
			}
		})
	}
}

func TestExecCommandAndPorts(t *testing.T) {
	r := Classify(httptest.NewRequest("POST", "/api/v1/namespaces/a/pods/p/exec?command=rm&command=-rf&command=%2F&container=c", nil), nil)
	if strings.Join(r.ExecCommand, " ") != "rm -rf /" {
		t.Fatalf("command %q", r.ExecCommand)
	}
	r = Classify(httptest.NewRequest("POST", "/api/v1/namespaces/a/pods/p/portforward?ports=5432&ports=80", nil), nil)
	if strings.Join(r.Ports, ",") != "5432,80" {
		t.Fatalf("ports %q", r.Ports)
	}
}

func TestFingerprint(t *testing.T) {
	mk := func(url, body string) *Request {
		return Classify(httptest.NewRequest(http.MethodPatch, url, strings.NewReader(body)), []byte(body))
	}
	a := mk("/api/v1/namespaces/a/configmaps/c?fieldManager=kubectl", `{"data":{"k":"v"}}`)
	b := mk("/api/v1/namespaces/a/configmaps/c?fieldManager=kubectl&dryRun=All", `{"data":{"k":"v"}}`)
	c := mk("/api/v1/namespaces/a/configmaps/c?fieldManager=kubectl", `{"data":{"k":"w"}}`)
	if a.Fingerprint("ctx") != b.Fingerprint("ctx") {
		t.Error("dryRun must not change the fingerprint")
	}
	if a.Fingerprint("ctx") == c.Fingerprint("ctx") {
		t.Error("a different body must change the fingerprint")
	}
	ws := Classify(httptest.NewRequest(http.MethodGet, "/api/v1/namespaces/a/pods/p/exec?command=ls", nil), nil)
	spdy := Classify(httptest.NewRequest(http.MethodPost, "/api/v1/namespaces/a/pods/p/exec?command=ls", nil), nil)
	if ws.Fingerprint("ctx") != spdy.Fingerprint("ctx") {
		t.Error("the WebSocket and SPDY forms of one exec must match")
	}
	if a.Fingerprint("ctx") == a.Fingerprint("other") {
		t.Error("the context must change the fingerprint")
	}
}

func TestTarget(t *testing.T) {
	cases := map[string]string{
		"/api/v1/namespaces/shop":                             "namespace shop",
		"/apis/apps/v1/namespaces/shop/deployments/web":       "deployment/web in shop",
		"/apis/apps/v1/namespaces/shop/deployments/web/scale": "deployment/web (scale) in shop",
		"/api/v1/namespaces/shop/persistentvolumeclaims/data": "persistentvolumeclaim/data in shop",
		"/api/v1/namespaces/shop/pods":                        "pods in shop",
		"/apis/networking.k8s.io/v1/namespaces/a/ingresses/x": "ingress/x in a",
		"/apis/storage.k8s.io/v1/storageclasses/standard":     "storageclass/standard",
		"/api/v1/namespaces/a/endpoints/x":                    "endpoints/x in a",
	}
	for url, want := range cases {
		r := Classify(httptest.NewRequest("DELETE", url, nil), nil)
		if got := r.Target(); got != want {
			t.Errorf("%s: got %q, want %q", url, got, want)
		}
	}
}

// C1 and L1: a DELETE is a dry run only when the API server will treat it
// as one, and for a DELETE with a body that is decided by the body.
func TestDeleteDryRunFollowsTheServerRule(t *testing.T) {
	cases := []struct {
		path, body string
		want       Class
	}{
		{"/api/v1/namespaces/a/configmaps/c?dryRun=All", "", DryRun},
		{"/api/v1/namespaces/a/configmaps/c?dryRun=All", `{"kind":"DeleteOptions","apiVersion":"v1"}`, Write},
		{"/api/v1/namespaces/a/configmaps?dryRun=All", `{"kind":"DeleteOptions","apiVersion":"v1"}`, Write},
		{"/api/v1/namespaces/a/configmaps?dryRun=All", "", DryRun},
		{"/api/v1/namespaces/a/configmaps/c", `{"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}`, DryRun},
		{"/api/v1/namespaces/a/configmaps/c?dryRun=All", `{"DryRun":["All"]}`, Write},
		{"/api/v1/namespaces/a/configmaps/c?dryRun=All", " ", Write},
	}
	for _, c := range cases {
		r := httptest.NewRequest("DELETE", c.path, strings.NewReader(c.body))
		if got := Classify(r, []byte(c.body)).Class; got != c.want {
			t.Errorf("DELETE %s body %q: %s, want %s", c.path, c.body, got, c.want)
		}
	}
	r := httptest.NewRequest("PATCH", "/api/v1/namespaces/a/configmaps/c?dryRun=All&dryRun=", nil)
	if got := Classify(r, []byte("{}")).Class; got != Write {
		t.Errorf("two dryRun values: %s", got)
	}
}

// H7 and L2: only exec, attach, port-forward and proxy may switch
// protocols. An upgrade anywhere else is asked as unknown.
func TestUpgradeOutsideConnectIsUnknown(t *testing.T) {
	cases := []struct {
		method, path string
		want         Class
	}{
		{"GET", "/apis/subresources.kubevirt.io/v1/namespaces/a/virtualmachineinstances/vm/console", Unknown},
		{"GET", "/apis/subresources.kubevirt.io/v1/namespaces/a/virtualmachineinstances/vm/vnc", Unknown},
		{"PATCH", "/api/v1/namespaces/a/configmaps/c", Unknown},
		{"GET", "/api/v1/namespaces/a/pods/p/exec?command=ls", Connect},
		{"POST", "/api/v1/namespaces/a/pods/p/portforward", Connect},
		{"GET", "/api/v1/namespaces/a/configmaps?watch=true", Read},
		{"GET", "/api/v1/namespaces/a/secrets?watch=true", SensitiveRead},
		{"GET", "/version", Unknown},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		if got := Classify(r, nil).Class; got != c.want {
			t.Errorf("%s %s with Upgrade: %s, want %s", c.method, c.path, got, c.want)
		}
	}
}

// TestR2WatchLikeTheAPIServer is R2-L2 of the round-2 review: watch=yes is
// a watch for the API server, and was a list for kube-belay.
func TestR2WatchLikeTheAPIServer(t *testing.T) {
	for q, want := range map[string]string{
		"watch=true": "watch", "watch=1": "watch", "watch=yes": "watch", "watch=": "watch", "watch=TRUE": "watch",
		"watch=0": "list", "watch=false": "list", "watch=False": "list", "": "list", "watch=0&watch=1": "list",
	} {
		r := Classify(httptest.NewRequest("GET", "/api/v1/namespaces/a/secrets?"+q, nil), nil)
		if r.Verb != want {
			t.Errorf("%q: verb %s, want %s", q, r.Verb, want)
		}
	}
}

// Wave 1: an eviction (kubectl drain) is named as one, not as a create.
func TestEvictionAction(t *testing.T) {
	r := Classify(httptest.NewRequest("POST", "/api/v1/namespaces/shop/pods/web-1/eviction", nil), []byte("{}"))
	if !r.IsEviction() || r.Action() != "evict" || r.Target() != "pod/web-1 (eviction) in shop" {
		t.Fatalf("eviction: %v %q %q", r.IsEviction(), r.Action(), r.Target())
	}
	for _, p := range []string{"/api/v1/namespaces/shop/pods", "/api/v1/namespaces/shop/pods/web-1/binding", "/apis/x.example.com/v1/namespaces/shop/pods/web-1/eviction"} {
		if r := Classify(httptest.NewRequest("POST", p, nil), []byte("{}")); r.IsEviction() || r.Action() != "create" {
			t.Errorf("%s: %v %q", p, r.IsEviction(), r.Action())
		}
	}
}

// Wave 1: a server-side apply that creates the object was labelled PATCH
// above "What changes: a new object is created".
func TestCreatingPatchAction(t *testing.T) {
	r := Classify(httptest.NewRequest("PATCH", "/api/v1/namespaces/shop/configmaps/cfg", nil), []byte("{}"))
	r.ContentType = "application/apply-patch+yaml"
	if r.Action() != "patch" {
		t.Fatalf("an SSA patch of an existing object: %q", r.Action())
	}
	r.Creates = true
	if r.Action() != "create (server-side apply)" {
		t.Errorf("an SSA create: %q", r.Action())
	}
	u := Classify(httptest.NewRequest("PUT", "/api/v1/namespaces/shop/configmaps/cfg", nil), []byte("{}"))
	u.Creates = true
	if u.Action() != "create (replace)" {
		t.Errorf("a PUT that creates: %q", u.Action())
	}
}
