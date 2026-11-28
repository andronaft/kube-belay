package simulate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/deleteopts"
)

func TestDryRunDeleteBodyJSONAndProtobuf(t *testing.T) {
	bg := metav1.DeletePropagationForeground
	opts := &metav1.DeleteOptions{PropagationPolicy: &bg}
	opts.APIVersion, opts.Kind = "v1", "DeleteOptions"
	js, _ := json.Marshal(opts)

	info, ok := runtime.SerializerInfoForMediaType(scheme.Codecs.SupportedMediaTypes(), runtime.ContentTypeProtobuf)
	if !ok {
		t.Fatal("no protobuf serializer")
	}
	enc := scheme.Codecs.EncoderForVersion(info.Serializer, schema.GroupVersion{Version: "v1"}) // as the typed core client sends it
	var pb strings.Builder
	if err := enc.Encode(opts, &pb); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"json": js, "protobuf": []byte(pb.String())} {
		out, err := deleteopts.DryRunBody(body)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got metav1.DeleteOptions
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got.DryRun) != 1 || got.DryRun[0] != "All" || got.PropagationPolicy == nil || *got.PropagationPolicy != bg {
			t.Fatalf("%s: %s", name, out)
		}
	}
	if _, err := deleteopts.DryRunBody([]byte("not json")); err == nil {
		t.Fatal("an unreadable body must not be dry-run")
	}
}

// The dry run of a DELETE with a body must carry dryRun in the body; a
// server that ignores the query parameter (as kube-apiserver does when a
// body is present) would otherwise delete.
func TestDeleteDryRunNeverRelyOnQueryAlone(t *testing.T) {
	var sawBody string
	var deletes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"c","resourceVersion":"3"}}`))
			return
		}
		b := make([]byte, 1024)
		n, _ := r.Body.Read(b)
		sawBody = string(b[:n])
		var o metav1.DeleteOptions
		json.Unmarshal(b[:n], &o)
		if len(o.DryRun) == 0 {
			deletes++ // what kube-apiserver does: the body's options win
		}
		w.Write([]byte(`{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"c"}}`))
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	s := &Simulator{Client: srv.Client(), Base: base}
	body := `{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}`
	r := classify.Classify(httptest.NewRequest("DELETE", "/api/v1/namespaces/a/configmaps/c", strings.NewReader(body)), []byte(body))
	sim := s.Simulate(t.Context(), r)
	if sim.Err != nil || deletes != 0 || !strings.Contains(sawBody, `"dryRun":["All"]`) {
		t.Fatalf("err=%v deletes=%d body=%s", sim.Err, deletes, sawBody)
	}
	if sim.BeforeRV != "3" {
		t.Fatalf("before rv %q", sim.BeforeRV)
	}
}

func TestRejectionAndUnknown(t *testing.T) {
	code := 422
	msg := "field is immutable"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status"}, Message: msg, Code: int32(code)})
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	s := &Simulator{Client: srv.Client(), Base: base}
	r := classify.Classify(httptest.NewRequest("PATCH", "/api/v1/namespaces/a/configmaps/c", nil), []byte("{}"))
	if sim := s.Simulate(t.Context(), r); sim.Rejected == nil || sim.Rejected.Code != 422 || sim.State() != "rejected" {
		t.Fatalf("%+v", sim)
	}
	msg = `admission webhook "x.example.com" does not support dry run`
	code = 400
	if sim := s.Simulate(t.Context(), r); sim.Err == nil || sim.State() != "unknown" {
		t.Fatalf("webhook without dry run: %+v", sim)
	}
	code = 503
	if sim := s.Simulate(t.Context(), r); sim.Err == nil {
		t.Fatalf("5xx: %+v", sim)
	}
}

// C2: the read before a create must ask for the object by its real name,
// escaped once. Any name that needs escaping used to be escaped twice, the
// read failed, and the dry run was never sent.
func TestBeforeReadEscapesNamesOnce(t *testing.T) {
	names := []string{"plain", "evil x", "evil:x", "Ünïcödé-ñame", "evil\x1bx", "a\u202ebc", "zero\u200bwidth", "tab\there", "new\nline", "q?uery", "hash#tag"}
	var gets []string
	var dryRuns int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets = append(gets, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		dryRuns++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"kind":"ClusterRoleBinding","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"name":"x"}}`))
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	s := &Simulator{Client: srv.Client(), Base: base}
	const coll = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	for _, name := range names {
		gets, dryRuns = nil, 0
		b, _ := json.Marshal(map[string]any{"metadata": map[string]any{"name": name}})
		hr := httptest.NewRequest("POST", coll, strings.NewReader(string(b)))
		hr.Header.Set("Content-Type", "application/json")
		sim := s.Simulate(t.Context(), classify.Classify(hr, b))
		if len(gets) != 1 || gets[0] != coll+"/"+name {
			t.Errorf("%q: read %q, want %q", name, gets, coll+"/"+name)
		}
		if sim.Err != nil || sim.After == nil || dryRuns != 1 {
			t.Errorf("%q: err=%v dryRuns=%d", name, sim.Err, dryRuns)
		}
	}
	// Names that cannot be a path segment are not read back (that would
	// read another object), the dry run still runs, and the result is
	// marked unknown.
	for _, name := range []string{"a/../b", "50%", "..", "."} {
		gets, dryRuns = nil, 0
		b, _ := json.Marshal(map[string]any{"metadata": map[string]any{"name": name}})
		hr := httptest.NewRequest("POST", coll, strings.NewReader(string(b)))
		hr.Header.Set("Content-Type", "application/json")
		sim := s.Simulate(t.Context(), classify.Classify(hr, b))
		if len(gets) != 0 || dryRuns != 1 || sim.Err == nil {
			t.Errorf("%q: gets=%v dryRuns=%d err=%v", name, gets, dryRuns, sim.Err)
		}
	}
}

// A failed read before the write does not stop the dry run: the answer is
// kept for the rules, and the simulation is marked unknown.
func TestBeforeReadFailureKeepsTheDryRunAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"kind":"ClusterRoleBinding","roleRef":{"name":"cluster-admin"},"metadata":{"name":"x"}}`))
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	s := &Simulator{Client: srv.Client(), Base: base}
	b := []byte(`{"metadata":{"name":"x"}}`)
	hr := httptest.NewRequest("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", strings.NewReader(string(b)))
	hr.Header.Set("Content-Type", "application/json")
	sim := s.Simulate(t.Context(), classify.Classify(hr, b))
	if sim.Err == nil || sim.After == nil || sim.State() != "unknown" {
		t.Fatalf("%+v", sim)
	}
}

// Wave 1: an eviction a PodDisruptionBudget does not allow is answered 429
// by the API server. That is a refusal of the real write (Rejected), read
// with the pod as Before; any other 429 (API Priority and Fairness
// throttling) is still a dry run that could not run.
func TestEvictionPDB429IsARefusal(t *testing.T) {
	msg := "Cannot evict pod as it would violate the pod's disruption budget."
	var gets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			gets = append(gets, r.URL.Path)
			json.NewEncoder(w).Encode(map[string]any{"kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "a"}})
			return
		}
		w.WriteHeader(429)
		json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status"}, Message: msg, Code: 429, Reason: metav1.StatusReasonTooManyRequests})
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	s := &Simulator{Client: srv.Client(), Base: base}
	ev := classify.Classify(httptest.NewRequest("POST", "/api/v1/namespaces/a/pods/p/eviction", nil), []byte(`{"apiVersion":"policy/v1","kind":"Eviction"}`))
	sim := s.Simulate(t.Context(), ev)
	if sim.Rejected == nil || sim.Rejected.Code != 429 || sim.Err != nil {
		t.Fatalf("PDB refusal: %+v", sim)
	}
	if len(gets) != 1 || gets[0] != "/api/v1/namespaces/a/pods/p" || kobjName(sim.Before) != "p" {
		t.Errorf("the pod an eviction deletes is read as Before: gets %q, before %v", gets, sim.Before)
	}
	msg = "Too many requests, please try again later."
	if sim := s.Simulate(t.Context(), ev); sim.Err == nil || sim.Rejected != nil {
		t.Errorf("a throttling 429 on an eviction: %+v", sim)
	}
	msg = "Cannot evict pod as it would violate the pod's disruption budget."
	cm := classify.Classify(httptest.NewRequest("POST", "/api/v1/namespaces/a/configmaps", nil), []byte(`{}`))
	if sim := s.Simulate(t.Context(), cm); sim.Err == nil || sim.Rejected != nil {
		t.Errorf("a 429 on something that is not an eviction: %+v", sim)
	}
}

func kobjName(o map[string]any) string {
	m, _ := o["metadata"].(map[string]any)
	n, _ := m["name"].(string)
	return n
}
