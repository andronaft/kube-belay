package proxy

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/message"
)

// One review per Helm command. Helm keeps its release records as Secrets
// (sh.helm.release.v1.<release>.v<N>) and reads, creates, replaces and
// deletes them around every install, upgrade and uninstall: 14 of the 21
// prompts of a 3-object chart in the round-2 real-agent run. Once the
// person says yes to a request of a release (a record read or write, or an
// object of the chart, which Helm annotates with the release), Helm's
// record requests for that same release and namespace from that same
// connection pass, each printed as one HELM line, until the connection is
// quiet for 30 s (10 minutes at most). Never other Secrets, never the
// chart's objects (they are asked, or covered by [r] like any other), and
// never because of the User-Agent alone.

// objectOf is the object a request's Helm annotations are read from: the
// dry-run answer, or for a delete the live object.
func objectOf(p *request) map[string]any {
	if p.sim == nil {
		return nil
	}
	if p.req.Verb == "delete" || p.req.Verb == "deletecollection" || p.sim.After == nil {
		return p.sim.Before
	}
	return p.sim.After
}

func (s *Server) helmKey(p *request, ns, release string) string {
	return approve.HelmKey(p.r.RemoteAddr+"\x00"+p.req.UserAgent, ns, release)
}

// helmCovered forwards a Helm record request a release grant covers.
func (s *Server) helmCovered(w http.ResponseWriter, p *request) bool {
	rel, ns, record, ok := approve.HelmRelease(p.req, objectOf(p))
	if !ok || !record || consequence.MaxSeverity(p.findings).Rank() >= consequence.High.Rank() {
		return false
	}
	g, ok := s.Grants.TakeHelm(s.helmKey(p, ns, rel))
	if !ok {
		return false
	}
	s.forward(w, p, audit.Verdict{Action: "allow", By: "grant", Grant: fmt.Sprintf("helm release %s (%s)", rel, g.AskID)},
		[]string{message.HelmWarning(g.AskID, rel)})
	return true
}

// helmApproved starts a release grant after a yes to a request of a
// release.
func (s *Server) helmApproved(p *request, askID string) {
	if rel, ns, _, ok := approve.HelmRelease(p.req, objectOf(p)); ok {
		s.Grants.AddHelm(s.helmKey(p, ns, rel), askID)
	}
}

// secretsNamesOnly lets a plain list of Secrets through without a person,
// with every value removed (keys and names kept): `kubectl get secrets -o
// name` and `-o yaml` send the same request, so kube-belay cannot tell
// whether the agent would print the values; with them removed it does not
// matter. The round-2 real agent's first move was `-o name`, and the
// prompt claimed the values went to its model. A watch, a table that asks
// for whole objects, and Helm's record lists (Helm needs the values) are
// still asked; a single Secret is still asked.
func (s *Server) secretsNamesOnly(w http.ResponseWriter, p *request) bool {
	r := p.req
	if r.Class != classify.SensitiveRead || r.GroupResource() != "secrets" || r.Method != http.MethodGet || r.Verb != "list" ||
		r.Upgrade || r.Subresource != "" || r.Aggregated != "" {
		return false
	}
	if strings.Contains(p.r.Header.Get("Accept"), "as=") {
		return false
	}
	if _, _, record, _ := approve.HelmRelease(r, nil); record || strings.Contains(p.r.URL.Query().Get("labelSelector"), "owner=helm") {
		return false
	}
	p.hide = true
	s.forward(w, p, audit.Verdict{Action: "allow", By: "kube-belay", Reason: "a list of Secrets with their values removed"}, []string{message.SecretNamesOnlyWarning(p.id)})
	return true
}
