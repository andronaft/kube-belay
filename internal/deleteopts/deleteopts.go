// Package deleteopts reads the DeleteOptions of a DELETE request the way
// kube-apiserver does, and answers the one question kube-belay must never
// get wrong: will the API server treat this request as a dry run?
//
// The API server's rule (checked against a real kube-apiserver in the
// envtest test TestServerDeleteDryRunRule): for delete and
// deletecollection, when the request has a body (any body, even one byte),
// the options come from the body only and the query string is ignored.
// Only an empty body lets the query's dryRun count.
package deleteopts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	sigsjson "sigs.k8s.io/json"
)

// protobufMagic starts every Kubernetes protobuf body.
var protobufMagic = []byte("k8s\x00")

// IsProtobuf reports whether a body is Kubernetes protobuf.
func IsProtobuf(body []byte) bool { return bytes.HasPrefix(body, protobufMagic) }

// Parse decodes a DeleteOptions body: JSON (kubectl) or protobuf (client-go
// programs using the typed clients). An empty body gives empty options.
// JSON is decoded case-sensitively, as the API server does: encoding/json
// would read {"DRYRUN":["All"]} as a dry run, the API server does not.
// Anything else (whitespace only, YAML, garbage) is an error: kube-belay
// does not guess what the API server would make of it.
func Parse(body []byte) (*metav1.DeleteOptions, error) {
	if len(body) == 0 {
		return &metav1.DeleteOptions{}, nil
	}
	if IsProtobuf(body) {
		obj, _, err := scheme.Codecs.UniversalDeserializer().Decode(body, nil, nil)
		if err != nil {
			return nil, err
		}
		if o, ok := obj.(*metav1.DeleteOptions); ok {
			return o, nil
		}
		return nil, fmt.Errorf("unexpected %T in a delete body", obj)
	}
	o := &metav1.DeleteOptions{}
	if err := sigsjson.UnmarshalCaseSensitivePreserveInts(body, o); err != nil {
		return nil, err
	}
	return o, nil
}

// allDryRun is the API server's test: at least one value, and every value
// "All" (any other value is refused by validation).
func allDryRun(v []string) bool {
	if len(v) == 0 {
		return false
	}
	for _, s := range v {
		if s != metav1.DryRunAll {
			return false
		}
	}
	return true
}

// QueryDryRun reports whether the query asks for a dry run: dryRun=All,
// with no other dryRun value.
func QueryDryRun(q url.Values) bool { return allDryRun(q["dryRun"]) }

// ServerDryRun reports whether the API server will treat the request as a
// dry run. For DELETE the body decides when there is one; for every other
// method the query does (create, update and patch read their options from
// the query, the body is the object).
func ServerDryRun(method string, q url.Values, body []byte) bool {
	if method == "DELETE" && len(body) > 0 {
		o, err := Parse(body)
		return err == nil && allDryRun(o.DryRun)
	}
	return QueryDryRun(q)
}

// ErrUnreadable is wrapped by DryRunBody when the agent's options cannot be
// read, so a dry run cannot be added to them safely.
var ErrUnreadable = errors.New("kube-belay cannot read the delete options, so it cannot add dryRun to them safely; nothing was sent")

// DryRunBody returns the agent's DeleteOptions with dryRun: [All] set, as
// JSON. A JSON body is changed in place (every other field kept byte for
// byte as a value, including fields this build does not know); a protobuf
// body is decoded and re-encoded as JSON. An empty body becomes
// {"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}, so the dry
// run never depends on the query parameter.
func DryRunBody(body []byte) ([]byte, error) {
	if len(body) == 0 || IsProtobuf(body) {
		o, err := Parse(body)
		if err != nil {
			return nil, fmt.Errorf("%w (%v)", ErrUnreadable, err)
		}
		o.DryRun = []string{metav1.DryRunAll}
		o.APIVersion, o.Kind = "v1", "DeleteOptions"
		return json.Marshal(o)
	}
	if _, err := Parse(body); err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrUnreadable, err)
	}
	var m map[string]any
	if err := sigsjson.UnmarshalCaseSensitivePreserveInts(body, &m); err != nil || m == nil {
		// "null" parses as empty options; send explicit ones.
		o := &metav1.DeleteOptions{DryRun: []string{metav1.DryRunAll}}
		o.APIVersion, o.Kind = "v1", "DeleteOptions"
		return json.Marshal(o)
	}
	m["dryRun"] = []string{metav1.DryRunAll}
	return json.Marshal(m)
}

// PropagationPolicy is the propagation the API server will use for most
// kinds: the body's policy, Orphan for orphanDependents, else Background.
// An unreadable body counts as Background (the request then fails on the
// server anyway).
func PropagationPolicy(body []byte) string {
	o, err := Parse(body)
	if err != nil {
		return "Background"
	}
	if o.PropagationPolicy != nil && *o.PropagationPolicy != "" {
		return string(*o.PropagationPolicy)
	}
	if o.OrphanDependents != nil && *o.OrphanDependents {
		return "Orphan"
	}
	return "Background"
}
