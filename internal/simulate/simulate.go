// Package simulate replays a write against the API server with dryRun=All
// and reads the object as it is now, so the consequence rules can compare
// the two.
package simulate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	"k8s.io/client-go/kubernetes/scheme"

	"github.com/andronaft/kube-belay/internal/classify"
)

// Simulation is what the API server says a write would do.
type Simulation struct {
	// Before is the object as stored now (nil when it does not exist or the
	// request has no single target).
	Before map[string]any `json:"-"`
	// After is the API server's dry-run answer: the object it would store,
	// or for deletecollection the list of objects it would delete.
	After map[string]any `json:"-"`
	// BeforeRV is Before's resourceVersion ("" when absent).
	BeforeRV string `json:"beforeResourceVersion,omitempty"`
	// Rejected is set when the API server refused the dry run: the real
	// write would be refused the same way.
	Rejected *Rejection `json:"rejected,omitempty"`
	// Warnings are the API server's Warning headers on the dry run.
	Warnings []string `json:"warnings,omitempty"`
	// Err is set when the write could not be simulated at all.
	Err error `json:"-"`
}

// Rejection is a dry run the API server refused.
type Rejection struct {
	Code        int            `json:"code"`
	Status      *metav1.Status `json:"-"`
	Message     string         `json:"message"`
	Body        []byte         `json:"-"`
	ContentType string         `json:"-"`
}

// State is a short label for the log: ok, rejected, unknown.
func (s *Simulation) State() string {
	switch {
	case s == nil:
		return ""
	case s.Err != nil:
		return "unknown"
	case s.Rejected != nil:
		return "rejected"
	}
	return "ok"
}

// Simulator sends requests upstream with the human's credentials.
type Simulator struct {
	Client *http.Client // upstream client: real credentials, real server
	Base   *url.URL     // API server URL (scheme, host, optional path prefix)
}

// Simulate runs the dry run for a write. It never persists anything.
func (s *Simulator) Simulate(ctx context.Context, r *classify.Request) *Simulation {
	sim := &Simulation{}
	if path := s.beforePath(r); path != "" {
		obj, code, err := s.get(ctx, path)
		switch {
		case err != nil:
			sim.Err = fmt.Errorf("reading the current object: %w", err)
			return sim
		case code == http.StatusNotFound:
		case code/100 != 2:
			sim.Err = fmt.Errorf("reading the current object: HTTP %d", code)
			return sim
		default:
			sim.Before = obj
			sim.BeforeRV = nestedString(obj, "metadata", "resourceVersion")
		}
	}

	q, _ := url.ParseQuery(r.RawQuery)
	q.Set("dryRun", "All")
	body, contentType := r.Body, r.ContentType
	if r.Method == http.MethodDelete && len(bytes.TrimSpace(body)) > 0 {
		// The API server reads DeleteOptions from the body when there is one
		// and then ignores the dryRun query parameter: without this, the
		// "dry run" of `kubectl delete` (which always sends a body) would
		// really delete. Found by the envtest suite.
		b, err := dryRunDeleteBody(body)
		if err != nil {
			sim.Err = err
			return sim
		}
		body = b
		contentType = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, s.url(r.Path, q.Encode()), bytes.NewReader(body))
	if err != nil {
		sim.Err = err
		return sim
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kube-belay (dry run)")
	resp, err := s.Client.Do(req)
	if err != nil {
		sim.Err = fmt.Errorf("dry run: %w", err)
		return sim
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		sim.Err = fmt.Errorf("dry run: %w", err)
		return sim
	}
	ws, _ := utilnet.ParseWarningHeaders(resp.Header.Values("Warning"))
	for _, w := range ws {
		sim.Warnings = append(sim.Warnings, w.Text)
	}
	if resp.StatusCode/100 == 2 {
		var obj map[string]any
		if err := json.Unmarshal(answer, &obj); err != nil {
			sim.Err = fmt.Errorf("dry run answer is not JSON: %w", err)
			return sim
		}
		sim.After = obj
		return sim
	}
	st := &metav1.Status{}
	if json.Unmarshal(answer, st) != nil || st.Kind != "Status" {
		st = nil
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if st != nil && st.Message != "" {
		msg = st.Message
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || noDryRunSupport(msg) {
		sim.Err = errors.New("the API server could not run the dry run: " + msg)
		return sim
	}
	sim.Rejected = &Rejection{Code: resp.StatusCode, Status: st, Message: msg, Body: answer, ContentType: resp.Header.Get("Content-Type")}
	return sim
}

// ParseDeleteOptions reads a DeleteOptions body: JSON (kubectl) or
// protobuf (client-go programs using the typed clients).
func ParseDeleteOptions(body []byte) (*metav1.DeleteOptions, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return &metav1.DeleteOptions{}, nil
	}
	if bytes.HasPrefix(body, []byte("k8s\x00")) {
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
	if err := json.Unmarshal(body, o); err != nil {
		return nil, err
	}
	return o, nil
}

// dryRunDeleteBody turns the agent's DeleteOptions into JSON with
// dryRun: [All]. The agent's own bytes are kept for the real request.
func dryRunDeleteBody(body []byte) ([]byte, error) {
	o, err := ParseDeleteOptions(body)
	if err != nil {
		return nil, errors.New("kube-belay cannot read the delete options, so it cannot add dryRun to them safely; nothing was sent (" + err.Error() + ")")
	}
	o.DryRun = []string{metav1.DryRunAll}
	o.APIVersion, o.Kind = "v1", "DeleteOptions"
	return json.Marshal(o)
}

// noDryRunSupport spots admission webhooks with side effects, which make
// the API server refuse any dry run.
func noDryRunSupport(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "does not support dry run") || strings.Contains(m, "dryrun is not supported")
}

// CurrentResourceVersion reads the object's resourceVersion now ("" and
// false when it does not exist or the request has no single target).
func (s *Simulator) CurrentResourceVersion(ctx context.Context, r *classify.Request) (string, bool, error) {
	path := s.beforePath(r)
	if path == "" {
		return "", false, nil
	}
	obj, code, err := s.get(ctx, path)
	if err != nil {
		return "", false, err
	}
	if code == http.StatusNotFound {
		return "", false, nil
	}
	if code/100 != 2 {
		return "", false, fmt.Errorf("HTTP %d", code)
	}
	return nestedString(obj, "metadata", "resourceVersion"), true, nil
}

// beforePath is the GET path of the object a write targets.
func (s *Simulator) beforePath(r *classify.Request) string {
	switch r.Verb {
	case "update", "patch", "delete":
		return r.Path
	case "create":
		if r.Subresource != "" || r.Name != "" {
			return ""
		}
		name := bodyName(r)
		if name == "" {
			return ""
		}
		return strings.TrimSuffix(r.Path, "/") + "/" + url.PathEscape(name)
	}
	return ""
}

func bodyName(r *classify.Request) string {
	if !strings.Contains(r.ContentType, "json") && r.ContentType != "" {
		return ""
	}
	var m struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if json.Unmarshal(r.Body, &m) != nil {
		return ""
	}
	return m.Metadata.Name
}

func (s *Simulator) url(path, rawQuery string) string {
	u := *s.Base
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = rawQuery
	return u.String()
}

func (s *Simulator) get(ctx context.Context, path string) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(path, ""), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kube-belay (read before write)")
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, resp.StatusCode, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, resp.StatusCode, err
	}
	return obj, resp.StatusCode, nil
}

func nestedString(obj map[string]any, path ...string) string {
	var cur any = obj
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[p]
	}
	s, _ := cur.(string)
	return s
}
