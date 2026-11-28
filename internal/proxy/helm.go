package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/audit"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/message"
)

// One review per Helm command. Helm keeps its release records as Secrets
// (sh.helm.release.v1.<release>.v<N>, type helm.sh/release.v1) and reads,
// creates, replaces and deletes them around every install, upgrade and
// uninstall: 14 of the 21 prompts of a 3-object chart in the round-2
// real-agent run.
//
// A release grant starts only from the person's yes to a read of that
// release's records (Helm's first request of every command is one), and
// the prompt says that the records hold the chart's values, passwords
// included, and that the agent's Helm reads them. Then Helm's record
// requests for that same release and namespace from that same connection
// pass, each printed as one HELM line, until the connection is quiet for
// 30 s (10 minutes at most). Never because of the User-Agent, and never
// because of an annotation or a label on another object: before round 3 a
// yes to a ConfigMap the agent had annotated with a release opened that
// release's records, and a Secret the agent labelled owner=helm came back
// in the record list with its values (R3-C1 of the round-3 review).
//
// Every answer to a record read (approved by the person or covered by the
// grant) is checked: only genuine records of the release (the name, type
// helm.sh/release.v1, the namespace) keep their values. Other Secrets in a
// list are removed from it; a single Secret that is not a genuine record
// loses its values. A record write is covered only when what it stores (or
// deletes) is a genuine record of that release.

// helmFilter says which release's records may pass with their values.
type helmFilter struct{ release, ns string }

type helmCtxKey struct{}

func (s *Server) helmKey(p *request, ns, release string) string {
	return approve.HelmKey(p.r.RemoteAddr+"\x00"+p.req.UserAgent, ns, release)
}

// helmRead marks a read of a release's records: its answer is filtered.
func helmRead(p *request) {
	if p.req.Class != classify.SensitiveRead || p.req.Verb != "get" && p.req.Verb != "list" {
		return
	}
	if rel, ns, _, ok := approve.HelmRelease(p.req, nil); ok {
		p.helm = &helmFilter{rel, ns}
	}
}

func afterOf(p *request) map[string]any {
	if p.sim == nil {
		return nil
	}
	return p.sim.After
}

// genuineWrite reports whether a record write stores or deletes a genuine
// record of the release.
func genuineWrite(p *request, rel, ns string) bool {
	sim := p.sim
	if sim == nil || sim.Err != nil || sim.Rejected != nil {
		return false
	}
	switch p.req.Verb {
	case "delete":
		return sim.Before != nil && approve.GenuineHelmRecord(sim.Before, rel, ns)
	case "create", "update", "patch":
		return sim.After != nil && approve.GenuineHelmRecord(sim.After, rel, ns) &&
			(sim.Before == nil || approve.GenuineHelmRecord(sim.Before, rel, ns))
	}
	return false
}

// helmCovered forwards a Helm record request a release grant covers.
func (s *Server) helmCovered(w http.ResponseWriter, p *request) bool {
	rel, ns, _, ok := approve.HelmRelease(p.req, afterOf(p))
	if !ok || consequence.MaxSeverity(p.findings).Rank() >= consequence.High.Rank() {
		return false
	}
	switch {
	case p.helm != nil:
	case p.req.Class == classify.Write && genuineWrite(p, rel, ns):
	default:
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

// helmApproved starts a release grant after a yes to a read of the
// release's records, and only then.
func (s *Server) helmApproved(p *request, askID string) {
	if p.helm != nil {
		s.Grants.AddHelm(s.helmKey(p, p.helm.ns, p.helm.release), askID)
	}
}

// helmListing reads, with the person's credentials, which Secrets a record
// read would return, for the prompt: the genuine records and the others
// (which kube-belay removes from the answer). Values are never kept.
func (s *Server) helmListing(ctx context.Context, p *request) (records, others []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var items []map[string]any
	if p.req.Verb == "get" {
		obj, code, err := s.Sim.Get(ctx, p.req.Path)
		if err != nil {
			return nil, nil, err
		}
		if code == http.StatusNotFound {
			return nil, nil, nil
		}
		if code/100 != 2 {
			return nil, nil, fmt.Errorf("HTTP %d", code)
		}
		items = append(items, obj)
	} else {
		q, _ := url.ParseQuery(p.req.RawQuery)
		list, code, err := s.Sim.List(ctx, p.req.Path, url.Values{"labelSelector": {q.Get("labelSelector")}}.Encode())
		if err != nil {
			return nil, nil, err
		}
		if code/100 != 2 {
			return nil, nil, fmt.Errorf("HTTP %d", code)
		}
		for _, it := range kobj.Slice(list, "items") {
			if m, ok := it.(map[string]any); ok {
				items = append(items, m)
			}
		}
	}
	for _, it := range items {
		if approve.GenuineHelmRecord(it, p.helm.release, p.helm.ns) {
			records = append(records, kobj.Name(it))
		} else {
			others = append(others, kobj.Name(it))
		}
	}
	sort.Strings(records)
	sort.Strings(others)
	return records, others, nil
}

// filterHelmAnswer is the ReverseProxy response hook for helmSafe: an
// answer to a record read keeps the values of genuine records only.
func filterHelmAnswer(resp *http.Response) error {
	f, ok := resp.Request.Context().Value(helmCtxKey{}).(helmFilter)
	if !ok {
		return &errWithheld{"no release to check the answer against"}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSecretAnswer+1))
	resp.Body.Close()
	if err != nil {
		return &errWithheld{"reading the answer: " + err.Error()}
	}
	if len(body) > MaxSecretAnswer {
		return &errWithheld{"the answer is larger than " + strconv.Itoa(MaxSecretAnswer) + " bytes"}
	}
	if len(body) > 0 {
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mt != "application/json" {
			return &errWithheld{fmt.Sprintf("the answer is %q, not JSON", resp.Header.Get("Content-Type"))}
		}
		var v map[string]any
		if err := json.Unmarshal(body, &v); err != nil {
			return &errWithheld{"the answer is not a JSON object"}
		}
		removed, err := keepHelmRecords(v, f)
		if err != nil {
			return err
		}
		if len(removed) > 0 {
			if body, err = json.Marshal(v); err != nil {
				return &errWithheld{err.Error()}
			}
			resp.Header.Add("Warning", warningValue(message.HelmNotRecords(f.release, removed)))
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Encoding")
	return nil
}

// keepHelmRecords removes from a SecretList every item that is not a
// genuine record of the release, and empties the values of a single Secret
// that is not one. It returns the names it removed or emptied.
func keepHelmRecords(v map[string]any, f helmFilter) ([]string, error) {
	var removed []string
	switch kobj.Kind(v) {
	case "Secret":
		if !approve.GenuineHelmRecord(v, f.release, f.ns) {
			hideOne(v)
			removed = append(removed, kobj.Name(v))
		}
	case "SecretList":
		var keep []any
		for _, it := range kobj.Slice(v, "items") {
			m, ok := it.(map[string]any)
			if !ok {
				return nil, &errWithheld{"a list item is not an object"}
			}
			if approve.GenuineHelmRecord(m, f.release, f.ns) {
				keep = append(keep, m)
			} else {
				removed = append(removed, kobj.Name(m))
			}
		}
		if len(removed) > 0 {
			if keep == nil {
				keep = []any{}
			}
			v["items"] = keep
		}
	case "Status":
	default:
		return nil, &errWithheld{fmt.Sprintf("an answer of kind %q", kobj.Kind(v))}
	}
	return removed, nil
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
	if p.helm != nil || strings.Contains(p.r.URL.Query().Get("labelSelector"), "owner=helm") {
		return false
	}
	p.hide = true
	s.forward(w, p, audit.Verdict{Action: "allow", By: "kube-belay", Reason: "a list of Secrets with their values removed"}, []string{message.SecretNamesOnlyWarning(p.id)})
	return true
}
