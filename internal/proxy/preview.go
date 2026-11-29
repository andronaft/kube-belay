package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/deleteopts"
	"github.com/andronaft/kube-belay/internal/message"
)

// Preview mode (`kube-belay preview -- kubectl|helm …`): the client's reads
// reach the cluster, and every write stops here. A write is dry-run on the
// API server like any other, explained, and then answered with the dry
// run's own answer instead of being sent, so a client that sends several
// writes (Helm, kubectl apply of many objects) goes on to its next one. If
// kube-belay refused each write instead, Helm would stop at its first.
//
// Nothing is forwarded without dryRun=All, by construction in two places:
// previewed never calls forward for a write, and the upstream transport is
// wrapped in DryRunOnly, which refuses to carry one.

// SetPreview turns preview mode on. sink gets every write, in order, with
// what the dry run and the rules said about it.
func (s *Server) SetPreview(sink func(*approve.Ask)) { s.preview = sink }

// SetPreviewRefused gets, in preview mode, every request kube-belay refused
// to send at all (exec, attach, port-forward, proxy, a token, a protocol
// upgrade), as "METHOD path (why)": what those would do is not previewed,
// and the preview must say so (review of the hook, F5).
func (s *Server) SetPreviewRefused(sink func(string)) { s.previewRefused = sink }

func (s *Server) refusedInPreview(r *http.Request, why string) {
	if s.preview != nil && s.previewRefused != nil {
		s.previewRefused(r.Method + " " + r.URL.Path + " (" + why + ")")
	}
}

// previewed answers one request in preview mode.
func (s *Server) previewed(w http.ResponseWriter, p *request) {
	req := p.req
	if p.sim != nil {
		// A write (whatever class it was given after its dry run).
		a := approve.NewAsk(p.id)
		a.Req, a.Target, a.Peer, a.Sim, a.Blast, a.Findings, a.Changes, a.Decision = req, s.target(), p.r.RemoteAddr, p.sim, p.blast, p.findings, p.changes, p.decision
		s.preview(a)
		s.logRequest(p, &audit.Verdict{Action: "previewed", By: "kube-belay", Reason: "preview: answered with the dry run, not sent"}, 0, "")
		switch {
		case p.sim.Err != nil:
			writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, message.PreviewUnknown(p.id), req)
		case p.sim.Rejected != nil:
			s.answerRejected(w, p)
		default:
			body, err := json.Marshal(p.sim.After)
			if err != nil {
				writeStatus(w, http.StatusInternalServerError, metav1.StatusReasonInternalError, "kube-belay preview: "+err.Error(), req)
				return
			}
			code := http.StatusOK
			if req.Method == http.MethodPost && req.Verb == "create" {
				code = http.StatusCreated
			}
			h := w.Header()
			h.Add("Warning", warningValue(message.PreviewWarning(p.id)))
			h.Set("Content-Type", "application/json")
			h.Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(code)
			_, _ = w.Write(body)
		}
		return
	}
	v := audit.Verdict{Action: "allow", By: "preview"}
	switch req.Class {
	case classify.Read, classify.Discovery, classify.DryRun:
		// The agent's own dry runs carry dryRun=All already (and for a
		// delete, in its body: the classifier checked both).
		s.forward(w, p, v, nil)
	case classify.Review:
		// An access review stores nothing; it is still sent as a dry run,
		// so that no request leaves preview without one.
		q := p.r.URL.Query()
		q.Set("dryRun", "All")
		p.r.URL.RawQuery = q.Encode()
		s.forward(w, p, v, nil)
	case classify.SensitiveRead:
		// Helm reads its own release records (it cannot work without
		// them); every other Secret loses its values.
		if p.helm == nil {
			p.hide = true
		}
		s.forward(w, p, v, nil)
	default:
		s.refusedInPreview(p.r, string(req.Class)+" requests are not sent in a preview")
		s.deny(w, p, audit.Verdict{Action: "deny", By: "kube-belay", Reason: "preview: " + string(req.Class) + " requests are not sent"}, message.PreviewRefused(p.id, req))
	}
}

// ErrNotDryRun is what DryRunOnly returns for a request it will not carry.
var ErrNotDryRun = errors.New("kube-belay preview: refused to send a request that could change the cluster (not a GET, and not a dry run)")

// DryRunOnly wraps a transport so that it carries reads and dry runs and
// nothing else. A request passes when it is a GET or HEAD that does not
// switch protocols, or when the API server will treat it as a dry run by
// its own rule: the query says dryRun=All, except for a DELETE with a body,
// where the body's DeleteOptions must say dryRun: [All] (the API server
// then ignores the query). Everything else gets ErrNotDryRun and never
// leaves the machine.
func DryRunOnly(next http.RoundTripper) http.RoundTripper { return dryRunOnly{next} }

type dryRunOnly struct{ next http.RoundTripper }

func (d dryRunOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := checkDryRun(r); err != nil {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, err
	}
	return d.next.RoundTrip(r)
}

func checkDryRun(r *http.Request) error {
	if classify.IsUpgrade(r.Header) {
		return fmt.Errorf("%w: %s %s asks to switch protocols", ErrNotDryRun, r.Method, r.URL.Path)
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: %s %s", ErrNotDryRun, r.Method, r.URL.Path)
	}
	// The API server's own rule (deleteopts): the query decides, except for
	// a DELETE with a body, where the body does and the query is ignored.
	var body []byte
	if r.Method == http.MethodDelete && r.Body != nil && r.Body != http.NoBody {
		body, err = io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		r.Body.Close()
		if err != nil {
			return fmt.Errorf("%w: reading the body of DELETE %s: %v", ErrNotDryRun, r.URL.Path, err)
		}
		sent := body
		r.Body = io.NopCloser(bytes.NewReader(sent))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sent)), nil }
	}
	if !deleteopts.ServerDryRun(r.Method, q, body) {
		return fmt.Errorf("%w: %s %s", ErrNotDryRun, r.Method, r.URL.Path)
	}
	return nil
}
