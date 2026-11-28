package approve

import (
	"net/http/httptest"
	"testing"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// R4-M3: [r] and a batch yes never cover a new object with a name the
// cluster gives meaning to. R4-M2: EndpointSlices, Endpoints and Gateway
// API objects are never covered by [r], [a] or a batch yes.
func TestR4RestAndSimilarExclusions(t *testing.T) {
	post := func(path string) *classify.Request {
		return classify.Classify(httptest.NewRequest("POST", path, nil), []byte("{}"))
	}
	newObj := func(kind, name string) *simulate.Simulation {
		return &simulate.Simulation{After: map[string]any{"kind": kind, "metadata": map[string]any{"name": name}}}
	}
	for _, c := range []struct {
		path, kind, name string
		want             bool
	}{
		{"/api/v1/namespaces/shop/services", "Service", "web", true},
		{"/api/v1/namespaces/shop/services", "Service", "kubernetes", false},
		{"/api/v1/namespaces/shop/services", "Service", "kube-dns", false},
		{"/api/v1/namespaces/shop/configmaps", "ConfigMap", "kube-root-ca.crt", false},
		{"/api/v1/namespaces/shop/serviceaccounts", "ServiceAccount", "default", false},
		{"/api/v1/namespaces/shop/configmaps", "ConfigMap", "kubernetes", true},
		{"/api/v1/namespaces/shop/endpoints", "Endpoints", "web", false},
		{"/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices", "EndpointSlice", "web-x", false},
		{"/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes", "HTTPRoute", "r", false},
	} {
		if got := RestCovers(post(c.path), newObj(c.kind, c.name), nil); got != c.want {
			t.Errorf("RestCovers %s %s: %v, want %v", c.kind, c.name, got, c.want)
		}
	}
	for _, path := range []string{"/api/v1/namespaces/shop/endpoints", "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices",
		"/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways", "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes"} {
		if SimilarCovers(post(path), nil) {
			t.Errorf("[a] covers %s", path)
		}
	}
}
