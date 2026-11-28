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

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/deleteopts"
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
	// Untrusted is set when kube-belay chose not to dry-run the write
	// (an aggregated API, which may not honour dryRun).
	Untrusted bool `json:"untrusted,omitempty"`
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
//
// A failure to read the object as it is now does not stop the dry run:
// the API server's answer (the object it would store) is still worth
// having, because rules such as KB131 judge that answer alone. The
// simulation is then marked unknown (Err), and the rules treat it as the
// worst case.
func (s *Simulator) Simulate(ctx context.Context, r *classify.Request) *Simulation {
	sim := &Simulation{}
	var beforeErr error
	if path, ok := s.beforePath(r); path != "" {
		obj, code, err := s.get(ctx, path)
		switch {
		case err != nil:
			beforeErr = fmt.Errorf("reading the current object: %w", err)
		case code == http.StatusNotFound:
		case code/100 != 2:
			beforeErr = fmt.Errorf("reading the current object: HTTP %d", code)
		default:
			sim.Before = obj
			sim.BeforeRV = nestedString(obj, "metadata", "resourceVersion")
		}
	} else if !ok {
		beforeErr = errors.New("the object name in the request body cannot be read back from the API server")
	}

	q, _ := url.ParseQuery(r.RawQuery)
	q.Set("dryRun", "All")
	body, contentType := r.Body, r.ContentType
	if r.Method == http.MethodDelete {
		// The API server reads DeleteOptions from the body when there is one
		// (any body) and then ignores the dryRun query parameter. So the dry
		// run of a delete always carries its own body with dryRun: [All],
		// whatever the agent sent. Found by the envtest suite.
		b, err := deleteopts.DryRunBody(body)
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
		sim.Err = beforeErr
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
	if resp.StatusCode == http.StatusTooManyRequests && r.IsEviction() && DisruptionBudgetRefusal(st) {
		// A PodDisruptionBudget does not allow this eviction now: a real,
		// current refusal of the real write, not a dry run that could not
		// run (it was KB152 "could not preview"). The proxy never passes
		// the 429 on: client-go retries 429 by itself.
		sim.Rejected = &Rejection{Code: resp.StatusCode, Status: st, Message: msg, Body: answer, ContentType: resp.Header.Get("Content-Type")}
		return sim
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || noDryRunSupport(msg) {
		sim.Err = errors.New("the API server could not run the dry run: " + msg)
		return sim
	}
	// A refusal is a fact about the real write whatever the read before it
	// said: the real write would be refused the same way.
	sim.Rejected = &Rejection{Code: resp.StatusCode, Status: st, Message: msg, Body: answer, ContentType: resp.Header.Get("Content-Type")}
	return sim
}

// DisruptionBudgetRefusal reports whether a 429 Status is the API
// server's eviction refusal because of a PodDisruptionBudget (a cause of
// type DisruptionBudget, or its fixed message), not a rate limit (API
// Priority and Fairness answers 429 too, and that one is retried).
func DisruptionBudgetRefusal(st *metav1.Status) bool {
	if st == nil || st.Code != http.StatusTooManyRequests {
		return false
	}
	if st.Details != nil {
		for _, c := range st.Details.Causes {
			if c.Type == "DisruptionBudget" {
				return true
			}
		}
	}
	return strings.Contains(strings.ToLower(st.Message), "disruption budget")
}

// ParseDeleteOptions reads a DeleteOptions body (see deleteopts.Parse).
func ParseDeleteOptions(body []byte) (*metav1.DeleteOptions, error) { return deleteopts.Parse(body) }

// noDryRunSupport spots admission webhooks with side effects, which make
// the API server refuse any dry run.
func noDryRunSupport(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "does not support dry run") || strings.Contains(m, "dryrun is not supported")
}

// CurrentResourceVersion reads the object's resourceVersion now ("" and
// false when it does not exist or the request has no single target).
func (s *Simulator) CurrentResourceVersion(ctx context.Context, r *classify.Request) (string, bool, error) {
	path, _ := s.beforePath(r)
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

// beforePath is the GET path of the object a write targets. ok is false
// when there should be one but it cannot be built (a create whose body
// names the object with characters that cannot be a path segment).
//
// The path is unescaped, like r.Path: url() escapes it once. (Escaping the
// name here as well turned "evil x" into evil%2520x, the read failed, and
// with it the critical RBAC check: C2 of the round-1 review.)
func (s *Simulator) beforePath(r *classify.Request) (string, bool) {
	switch r.Verb {
	case "update", "patch", "delete":
		return r.Path, true
	case "create":
		if r.IsEviction() {
			// The pod it deletes.
			return "/api/" + r.Version + "/namespaces/" + r.Namespace + "/pods/" + r.Name, true
		}
		if r.Subresource != "" || r.Name != "" {
			return "", true
		}
		name := bodyName(r)
		if name == "" {
			return "", true
		}
		if name == "." || name == ".." || strings.ContainsAny(name, "/%") {
			// The API server refuses such names for every resource stored
			// by path; reading "a/../b" back would read another object.
			return "", false
		}
		return strings.TrimSuffix(r.Path, "/") + "/" + name, true
	}
	return "", true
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

// Get reads an object with the person's credentials (path unescaped, as
// in a Request). It returns the HTTP status; the object is nil unless 2xx.
func (s *Simulator) Get(ctx context.Context, path string) (map[string]any, int, error) {
	return s.get(ctx, path)
}

// List reads a collection with the person's credentials and a query (a
// label selector).
func (s *Simulator) List(ctx context.Context, path, rawQuery string) (map[string]any, int, error) {
	return s.getQuery(ctx, path, rawQuery)
}

func (s *Simulator) get(ctx context.Context, path string) (map[string]any, int, error) {
	return s.getQuery(ctx, path, "")
}

func (s *Simulator) getQuery(ctx context.Context, path, rawQuery string) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(path, rawQuery), nil)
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
