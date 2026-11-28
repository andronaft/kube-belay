package deleteopts

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
)

func protobuf(t *testing.T, o *metav1.DeleteOptions) []byte {
	t.Helper()
	info, _ := runtime.SerializerInfoForMediaType(scheme.Codecs.SupportedMediaTypes(), runtime.ContentTypeProtobuf)
	var b strings.Builder
	o.APIVersion, o.Kind = "v1", "DeleteOptions"
	if err := scheme.Codecs.EncoderForVersion(info.Serializer, schema.GroupVersion{Version: "v1"}).Encode(o, &b); err != nil {
		t.Fatal(err)
	}
	return []byte(b.String())
}

// The API server's rule for deletes: a body (any body) wins over the query.
func TestServerDryRun(t *testing.T) {
	all := url.Values{"dryRun": {"All"}}
	none := url.Values{}
	cases := []struct {
		name   string
		method string
		q      url.Values
		body   string
		want   bool
	}{
		{"delete, query only", "DELETE", all, "", true},
		{"delete, query and a body without dryRun (C1)", "DELETE", all, `{"kind":"DeleteOptions","apiVersion":"v1"}`, false},
		{"delete, query and an empty JSON object", "DELETE", all, `{}`, false},
		{"delete, query and whitespace", "DELETE", all, "\n", false},
		{"delete, query and null", "DELETE", all, "null", false},
		{"delete, body dryRun (kubectl --dry-run=server, L1)", "DELETE", none, `{"dryRun":["All"]}`, true},
		{"delete, body dryRun with the wrong case", "DELETE", all, `{"DRYRUN":["All"]}`, false},
		{"delete, body dryRun with another value", "DELETE", none, `{"dryRun":["All","x"]}`, false},
		{"delete, YAML body", "DELETE", all, "dryRun: [All]\n", false},
		{"delete, garbage", "DELETE", all, "{", false},
		{"patch, query", "PATCH", all, `{"dryRun":[]}`, true},
		{"patch, two query values", "PATCH", url.Values{"dryRun": {"All", ""}}, "", false},
		{"patch, lower case value", "PATCH", url.Values{"dryRun": {"all"}}, "", false},
		{"post, no query", "POST", none, `{"dryRun":["All"]}`, false},
	}
	for _, c := range cases {
		if got := ServerDryRun(c.method, c.q, []byte(c.body)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	pb := protobuf(t, &metav1.DeleteOptions{DryRun: []string{"All"}})
	if !ServerDryRun("DELETE", none, pb) {
		t.Error("protobuf body with dryRun")
	}
	if ServerDryRun("DELETE", all, protobuf(t, &metav1.DeleteOptions{})) {
		t.Error("protobuf body without dryRun, query All")
	}
}

func TestDryRunBodyKeepsUnknownFields(t *testing.T) {
	out, err := DryRunBody([]byte(`{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Foreground","gracePeriodSeconds":30,"futureField":{"a":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(out, &m)
	if m["futureField"] == nil || m["propagationPolicy"] != "Foreground" || m["gracePeriodSeconds"] != float64(30) {
		t.Fatalf("lost fields (L5): %s", out)
	}
	if !ServerDryRun("DELETE", nil, out) {
		t.Fatalf("not a dry run: %s", out)
	}
	for _, b := range []string{"", "null"} {
		out, err := DryRunBody([]byte(b))
		if err != nil || !ServerDryRun("DELETE", nil, out) {
			t.Fatalf("%q: %s %v", b, out, err)
		}
	}
	out, err = DryRunBody(protobuf(t, &metav1.DeleteOptions{}))
	if err != nil || !ServerDryRun("DELETE", nil, out) {
		t.Fatalf("protobuf: %s %v", out, err)
	}
	for _, b := range []string{"\n", "not json", "dryRun: [All]"} {
		if _, err := DryRunBody([]byte(b)); err == nil {
			t.Errorf("%q: an unreadable body must not be dry-run", b)
		}
	}
}
