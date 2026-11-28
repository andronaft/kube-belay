package proxy

// Round-2 review (28.11.2026) regression tests, from the reviewer's probes
// against feat/r1-first-run 5b49737. Each failed there.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/policy"
)

// R2-H6: the agent's OWN ?dryRun=All write to an aggregated API was class
// dry-run, allowed by default, and forwarded to the aggregated server,
// which is free to ignore dryRun.
func TestR2AggregatedAgentDryRunPasses(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	h.fake.mu.Lock()
	h.fake.put("/apis/apiregistration.k8s.io/v1/apiservices", map[string]any{"kind": "APIServiceList", "apiVersion": "apiregistration.k8s.io/v1",
		"metadata": map[string]any{}, "items": []any{map[string]any{"kind": "APIService", "apiVersion": "apiregistration.k8s.io/v1",
			"metadata": map[string]any{"name": "v1.subresources.kubevirt.io"},
			"spec":     map[string]any{"group": "subresources.kubevirt.io", "version": "v1", "service": map[string]any{"namespace": "kubevirt", "name": "virt-api"}}}}})
	h.fake.put("/apis/subresources.kubevirt.io/v1/namespaces/a/virtualmachines/vm/stop", map[string]any{"kind": "VM", "metadata": map[string]any{"name": "vm"}})
	h.fake.mu.Unlock()
	ch := h.async("PUT", "/apis/subresources.kubevirt.io/v1/namespaces/a/virtualmachines/vm/stop?dryRun=All", `{"kind":"VM","metadata":{"name":"vm"}}`)
	a := h.next()
	if a.Req.Class != "write" || !approve.NeedsTypedYes(a) || findingIDsOf(a) != "KB152" {
		t.Errorf("class %s, typed yes %v, findings %s", a.Req.Class, approve.NeedsTypedYes(a), findingIDsOf(a))
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Deny})
	if r := wait(t, ch); r.code != 403 || len(h.writes()) != 0 {
		t.Errorf("%d writes=%v", r.code, h.writes())
	}
}

func findingIDsOf(a *approve.Ask) string {
	var s []string
	for _, f := range a.Findings {
		s = append(s, f.ID)
	}
	return strings.Join(s, ",")
}

// R2-H3: impersonation allowed by a policy file was not in the banner.
// It is now; the write itself still passes, because the file says so.
func TestR2BannerHidesImpersonationAndCredentialAllow(t *testing.T) {
	pol := "defaults: {impersonation: allow, credential: allow}\n"
	p, err := policy.Parse([]byte(pol), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	through := strings.Join(p.LetsThrough(policy.Target{Context: "prod", Cluster: "https://prod"}), "\n")
	if !strings.Contains(through, "defaults.impersonation: allow") || !strings.Contains(through, "defaults.credential: allow") {
		t.Errorf("the banner does not name them: %q", through)
	}
}

// R2-H3: disabled rules were not in the banner.
func TestR2DisabledRulesAreNotInTheBanner(t *testing.T) {
	p, err := policy.Parse([]byte("consequences: {disable: [KB101, KB102, KB103, KB104, KB131]}\n"), "belay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	through := p.LetsThrough(policy.Target{Context: "prod"})
	if len(through) != 5 || !strings.Contains(through[4], "KB131") {
		t.Errorf("%q", through)
	}
}

// R2-H2: a retry that joined a waiting ask ran a change the person did not
// see. Now it joins only with the same digest; otherwise it is a new ask.
func TestR2RetryJoinsAskButRunsADifferentChange(t *testing.T) {
	h := newHarness(t, "", 700*time.Millisecond)
	h.fake.quiet = true
	first := h.do("PATCH", cmPath, patch, nil) // held, then 403 after 0.7 s
	a := h.next()
	if first.code != 403 {
		t.Fatalf("first: %d", first.code)
	}
	h.fake.change(cmPath, "changed-by-someone-else")
	ch := h.async("PATCH", cmPath, patch) // identical bytes
	time.Sleep(200 * time.Millisecond)
	if h.q.Len() != 2 {
		t.Fatalf("the retry joined the ask that shows something else: queue %d", h.q.Len())
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Allow}) // the old ask: a late yes for what it showed
	b := h.next()
	if b == a || !strings.Contains(b.Repeat, "shows something different") || !strings.Contains(approve.Render(b, false), "changed-by-someone-else") {
		t.Fatalf("second ask: %q\n%s", b.Repeat, approve.Render(b, false))
	}
	h.q.Answer(b, approve.Verdict{Action: policy.Deny})
	if r := wait(t, ch); r.code != 403 || len(h.writes()) != 0 {
		t.Errorf("retry: %d writes=%v", r.code, h.writes())
	}
}

// R2-C1 (fake API server): a write to a Secret is answered with the
// stored object; the values do not reach the agent.
func TestR2SecretValuesRemovedFromWriteAnswers(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	sp := "/api/v1/namespaces/default/secrets/db"
	h.fake.mu.Lock()
	h.fake.quiet = true
	h.fake.put(sp, map[string]any{"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": "db", "namespace": "default", "annotations": map[string]any{
			"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"password":"aHVudGVyMg=="}}`, "kubernetes.io/service-account.name": "app"}},
		"data": map[string]any{"password": "aHVudGVyMg=="}})
	h.fake.mu.Unlock()
	check := func(what string, r result) {
		t.Helper()
		if strings.Contains(r.body, "aHVudGVyMg") || r.code != 200 {
			t.Errorf("%s: %d %s", what, r.code, r.body)
		}
		if !strings.Contains(r.body, `"password":""`) || !strings.Contains(r.body, `"kubernetes.io/service-account.name":"app"`) {
			t.Errorf("%s: keys or kept annotations missing: %s", what, r.body)
		}
		if !strings.Contains(strings.Join(r.warning, " "), "Secret values were removed") {
			t.Errorf("%s: no warning: %v", what, r.warning)
		}
	}
	// The agent's own dry run passes (class dry-run) without the values.
	check("PATCH ?dryRun=All", h.do("PATCH", sp+"?dryRun=All", `{}`, map[string]string{"Accept": "application/vnd.kubernetes.protobuf, application/json"}))
	// A no-op passes without a person, without the values.
	check("no-op PATCH", h.do("PATCH", sp, `{}`, nil))
	// An approved write: the person said yes to the change, not to the values.
	ch := h.async("PATCH", sp, `{"data":{"password":"bmV3"}}`)
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Allow})
	r := wait(t, ch)
	if strings.Contains(r.body, "bmV3") || strings.Contains(r.body, "aHVudGVyMg") {
		t.Errorf("approved write: %s", r.body)
	}
}

type lines struct {
	mu sync.Mutex
	l  []string
}

func (c *lines) Printf(f string, a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.l = append(c.l, fmt.Sprintf(f, a...))
}

func (c *lines) all() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.l, "\n")
}

// Item 11 of round 2: a change to an object kube-belay refused a write on,
// made some other way (the real-agent run deleted a namespace through the
// admin kubeconfig after the person said no), is printed and logged.
func TestR2OutOfBandChange(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	out := &lines{}
	h.srv.Out = out
	h.fake.quiet = true
	ch := h.async("DELETE", cmPath, "")
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	h.srv.checkOutOfBand(context.Background(), true)
	if got := h.srv.OutOfBand(); len(got) != 0 {
		t.Fatalf("nothing happened yet: %q", got)
	}
	// The agent deletes it with another credential.
	h.fake.mu.Lock()
	delete(h.fake.objs, cmPath)
	h.fake.mu.Unlock()
	h.srv.checkOutOfBand(context.Background(), true)
	got := h.srv.OutOfBand()
	if len(got) != 1 || !strings.Contains(got[0], "configmap/cm in default was deleted NOT through kube-belay") {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(out.all(), "!!!") {
		t.Errorf("not printed: %s", out.all())
	}
	found := false
	for _, e := range h.verifyLog() {
		found = found || e.Event == "out_of_band"
	}
	if !found {
		t.Error("not logged")
	}
	// A refused patch later approved and sent through kube-belay is not
	// reported.
	h.fake.mu.Lock()
	h.fake.put(cmPath, map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "cm", "namespace": "default"}, "data": map[string]any{"k": "old"}})
	h.fake.mu.Unlock()
	h.srv.checkOutOfBand(context.Background(), true) // the re-creation is the second out-of-band change
	ch = h.async("PATCH", cmPath, `{"data":{"k":"a"}}`)
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Allow})
	wait(t, ch)
	h.srv.checkOutOfBand(context.Background(), true)
	if got := h.srv.OutOfBand(); len(got) != 2 || !strings.Contains(got[1], "was created") {
		t.Errorf("%q", got)
	}
}

// Round 2, PR D item 3: after a yes to a request of a Helm release, Helm's
// record requests for that release from the same connection pass as one
// HELM line each; other Secrets and other connections are still asked.
func TestR2HelmReleaseGrant(t *testing.T) {
	h := newHarness(t, "", 5*time.Second)
	out := &lines{}
	h.srv.Out = out
	h.fake.quiet = true
	list := "/api/v1/namespaces/default/secrets"
	rec := list + "/sh.helm.release.v1.web2.v1"
	h.fake.mu.Lock()
	h.fake.put(rec, map[string]any{"kind": "Secret", "apiVersion": "v1", "type": "helm.sh/release.v1", "data": map[string]any{"release": helmRecordData("web2", "default", 1, "pending-install", "kind: ConfigMap\nmetadata: {name: web2-cm}\n")},
		"metadata": map[string]any{"name": "sh.helm.release.v1.web2.v1", "namespace": "default", "labels": map[string]any{"owner": "helm", "name": "web2", "status": "pending-install", "version": "1"}}})
	// The list holds the record and a Secret labelled like one (R3-C1): only
	// the record reaches Helm.
	h.fake.put(list, map[string]any{"kind": "SecretList", "apiVersion": "v1", "metadata": map[string]any{}, "items": []any{
		clone(h.fake.objs[rec]),
		map[string]any{"metadata": map[string]any{"name": "db-like", "namespace": "default", "labels": map[string]any{"owner": "helm", "name": "web2"}}, "data": map[string]any{"password": "c2VjcmV0"}},
	}})
	h.fake.put(list+"/db", map[string]any{"kind": "Secret", "apiVersion": "v1", "metadata": map[string]any{"name": "db", "namespace": "default"}, "data": map[string]any{"password": "eA=="}})
	h.fake.mu.Unlock()
	helmUA := map[string]string{"User-Agent": "Helm/4.3.1", "Accept": "application/json"}
	ch := make(chan result, 1)
	go func() { ch <- h.do("GET", list+"?labelSelector=name%3Dweb2%2Cowner%3Dhelm", "", helmUA) }()
	a := h.next()
	if a.Helm == nil || strings.Join(a.Helm.Records, ",") != "sh.helm.release.v1.web2.v1" || strings.Join(a.Helm.Others, ",") != "db-like" {
		t.Errorf("the prompt's listing: %+v", a.Helm)
	}
	h.q.Answer(a, approve.Verdict{Action: policy.Allow})
	if r := wait(t, ch); r.code != 200 || strings.Contains(r.body, "c2VjcmV0") || strings.Contains(r.body, "db-like") || !strings.Contains(r.body, helmRecordData("web2", "default", 1, "pending-install", "kind: ConfigMap\nmetadata: {name: web2-cm}\n")) ||
		!strings.Contains(strings.Join(r.warning, " "), "not Helm records of release web2") {
		t.Fatalf("list: %d %s %v", r.code, r.body, r.warning)
	}
	// The record: covered, values kept for Helm on the read, a HELM line.
	if r := h.do("GET", rec, "", helmUA); r.code != 200 || h.q.Len() != 0 || !strings.Contains(r.body, helmRecordData("web2", "default", 1, "pending-install", "kind: ConfigMap\nmetadata: {name: web2-cm}\n")) {
		t.Fatalf("record read: %d queue %d %s", r.code, h.q.Len(), r.body)
	}
	// Helm's status rewrite (pending-install → deployed, nothing else).
	deployed := `{"metadata":{"labels":{"status":"deployed"}},"data":{"release":"` + helmRecordData("web2", "default", 1, "deployed", "kind: ConfigMap\nmetadata: {name: web2-cm}\n") + `"}}`
	if r := h.do("PATCH", rec, deployed, helmUA); r.code != 200 || h.q.Len() != 0 ||
		!strings.Contains(strings.Join(r.warning, " "), "a record of release web2 read or rewritten by this Helm (status only), covered by your user's yes to request "+a.ID) {
		t.Fatalf("record write: %d queue %d %v", r.code, h.q.Len(), r.warning)
	}
	if !strings.Contains(out.all(), "HELM") {
		t.Errorf("no HELM line:\n%s", out.all())
	}
	// Another Secret from the same connection is asked.
	go func() { ch <- h.do("PATCH", list+"/db", `{"metadata":{"labels":{"a":"b"}}}`, helmUA) }()
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Deny})
	wait(t, ch)
	// The same record from another connection with the same User-Agent is asked.
	other := &http.Client{Transport: h.client.Transport.(*http.Transport).Clone()}
	h2 := *h
	h2.client = other
	go func() { ch <- h2.do("PATCH", rec, `{"metadata":{"labels":{"status":"x"}}}`, helmUA) }()
	h.q.Answer(h.next(), approve.Verdict{Action: policy.Deny})
	wait(t, ch)
}
