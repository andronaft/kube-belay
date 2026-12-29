package proxy

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"

	"github.com/andronaft/kube-belay/internal/approve"
	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/consequence"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/simulate"
)

// scaled are the resources whose replicas a HorizontalPodAutoscaler may own.
var scaled = map[string]bool{"deployments": true, "statefulsets": true, "replicasets": true, "replicationcontrollers": true}

// liveFacts reads what the wave 2 rules need from the cluster for a create,
// update or patch whose dry run was accepted (reads only, with the blast
// budget): what a StatefulSet scale-down stops and deletes, the autoscaler
// that owns the replicas, what the pods' service account may do, the pods a NetworkPolicy selects, and the delete
// that removing the last finalizer finishes.
func (s *Server) liveFacts(ctx context.Context, p *request, in *consequence.Input) {
	req, before, after := p.req, p.sim.Before, p.sim.After
	if p.sim.Err != nil || after == nil {
		return
	}
	if before != nil && req.Namespace != "" && (req.Subresource == "scale" || req.Subresource == "" && scaled[req.Resource]) {
		from, ok1 := kobj.Int(before, "spec", "replicas")
		to, ok2 := kobj.Int(after, "spec", "replicas")
		if ok1 && ok2 && from != to {
			if req.GroupResource() == "apps/statefulsets" && to < from {
				var sts map[string]any
				if req.Subresource == "" {
					sts = scaledAs(before, after)
				}
				in.Scale = s.Blast.ForStatefulSetScale(ctx, req.Namespace, req.Name, sts, from, to)
			}
			// When the autoscalers cannot be listed in full, KB128 says so at
			// info: an autoscaler undoes a scale, it does not make it more
			// dangerous.
			var read bool
			in.Autoscalers, read = s.Blast.Autoscalers(ctx, req.Namespace, classify.Singular(req.Resource), req.Name)
			in.AutoscalersUnknown = !read
		}
	}
	if req.Subresource != "" {
		return
	}
	if req.GroupResource() == "secrets" && before == nil && kobj.Str(after, "type") == consequence.HelmRecordType {
		// A new revision of a Helm release: the record of the one before.
		if rel, rev, ok := consequence.HelmRecordName(kobj.Name(after)); ok && rev > 1 {
			ns := kobj.Namespace(after)
			gctx, cancel := context.WithTimeout(ctx, s.Blast.BudgetFor())
			prev, code, err := s.Sim.Get(gctx, fmt.Sprintf("/api/v1/namespaces/%s/secrets/sh.helm.release.v1.%s.v%d", url.PathEscape(ns), url.PathEscape(rel), rev-1))
			cancel()
			if err == nil && code == http.StatusOK && approve.GenuineHelmRecord(prev, rel, ns) {
				in.HelmPrev = prev
			}
		}
	}
	if sa := consequence.NewAccount(before, after); sa != "" {
		ns := kobj.Namespace(after)
		if ns == "" {
			ns = req.Namespace
		}
		if consequence.AsksForToken(after) || !s.Blast.GivesNoToken(ctx, ns, sa) {
			in.Account = s.Blast.AccountPower(ctx, ns, sa)
		}
	}
	if req.GroupResource() == "apps/daemonsets" && before != nil {
		sel := []string{"spec", "template", "spec", "nodeSelector"}
		if old, cur := kobj.StringMap(before, sel...), kobj.StringMap(after, sel...); len(cur) > 0 && !maps.Equal(old, cur) {
			in.NodesLeft = s.Blast.NodesLeaving(ctx, old, cur)
		}
	}
	if req.GroupResource() == "networking.k8s.io/networkpolicies" {
		ns := kobj.Namespace(after)
		if ns == "" {
			ns = req.Namespace
		}
		in.Selected = s.Blast.PodsSelected(ctx, ns, kobj.Map(after, "spec", "podSelector"))
	}
	// Removing the last finalizer of an object that is being deleted
	// deletes it: what that delete takes with it, as for a delete.
	if before != nil && kobj.Get(before, "metadata", "deletionTimestamp") != nil &&
		len(kobj.Slice(before, "metadata", "finalizers")) > 0 && len(kobj.Slice(after, "metadata", "finalizers")) == 0 {
		del := *req
		del.Verb, del.Body = "delete", nil
		if p.blast = s.Blast.ForDelete(ctx, &del, &simulate.Simulation{Before: before, After: before}); p.blast != nil {
			p.blast.Finalizers = nil // they are what this write removes
		}
		in.Blast = p.blast
	}
}

// scaledAs is the StatefulSet before a write with the claim retention policy
// the write gives it: the controller scales down with the new one.
func scaledAs(before, after map[string]any) map[string]any {
	const field = "persistentVolumeClaimRetentionPolicy"
	sts, spec := maps.Clone(before), maps.Clone(kobj.Map(before, "spec"))
	if spec == nil {
		return before
	}
	delete(spec, field)
	if p := kobj.Get(after, "spec", field); p != nil {
		spec[field] = p
	}
	sts["spec"] = spec
	return sts
}

// podsUsing counts the pods that need what a delete of ConfigMaps, Secrets
// or service accounts removes (nil for any other delete).
func (s *Server) podsUsing(ctx context.Context, req *classify.Request, sim *simulate.Simulation) *blast.Uses {
	switch req.GroupResource() {
	case "configmaps", "secrets", "serviceaccounts":
	default:
		return nil
	}
	if req.Namespace == "" || req.Subresource != "" {
		return nil
	}
	var names []string
	add := func(o any) {
		if kobj.Str(o, "type") != consequence.HelmRecordType { // no pod reads one
			names = append(names, kobj.Name(o))
		}
	}
	if req.Verb == "deletecollection" {
		for _, it := range kobj.Slice(sim.After, "items") {
			add(it)
		}
	} else if sim.Before != nil {
		add(sim.Before)
	}
	if len(names) == 0 {
		return nil
	}
	return s.Blast.PodsUsing(ctx, req.Namespace, req.Resource, names)
}
