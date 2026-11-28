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
		out, err := dryRunDeleteBody(body)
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
	if _, err := dryRunDeleteBody([]byte("not json")); err == nil {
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
