package consequence

import (
	"fmt"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
)

// The wave 2 rule pack: writes that are common causes of outages and data
// loss and that got "no known risk" before (KB122–KB130, KB155), and two
// more ways to KB102.

// claimData is KB102 for one claim. how says, in brackets, why the claim
// goes when the request is not a delete of it ("" for a plain delete).
func (c *checker) claimData(p blast.PVC, how string) {
	if how != "" {
		how = " (" + how + ")"
	}
	if p.MaybeLost() {
		c.add("KB102", "the data on PersistentVolumeClaim %s/%s may be destroyed%s: kube-belay %s, so it cannot tell whether its reclaim policy is Delete", safeText(p.Namespace, 63), safeText(p.Name, 253), how, safeText(p.Why, 200))
		return
	}
	if !p.DataLost() {
		return
	}
	size := ""
	if p.Size != "" {
		size = " (" + p.Size + ")"
	}
	claim := "PersistentVolumeClaim " + p.Namespace + "/" + p.Name
	if p.Name == "" {
		claim = "PersistentVolume " + p.Volume + " (no claim)"
	}
	used := ""
	if len(p.UsedBy) > 0 {
		used = "; used by pod " + strings.Join(p.UsedBy, ", ")
	}
	c.add("KB102", "the data on %s is destroyed%s: volume %s%s has reclaim policy Delete, so the disk and its data are deleted with it%s", safeText(claim, 200), how, safeText(p.Volume, 253), size, safeText(used, 200))
}

// pendingWhy is the bracket for a claim whose delete was already waiting.
const pendingWhy = "the claim is already being deleted and only waits for the pods that use it, which this stops"

// ---- StatefulSet scale-down (KB122, KB102) -----------------------------------

func (c *checker) stsScale() {
	sd := c.in.Scale
	if sd == nil {
		return
	}
	what := "statefulset/" + safeText(sd.Name, 120)
	pods := nameList(sd.Pods, 5)
	if int64(len(sd.Pods)) < sd.From-sd.To {
		pods += fmt.Sprintf(" and %d more", sd.From-sd.To-int64(len(sd.Pods)))
	}
	var claims []string
	for _, p := range sd.Claims {
		claims = append(claims, p.Name)
	}
	switch {
	case sd.Unknown != "" && len(sd.Claims) == 0:
		// The claims could not be read: with whenScaled Delete, or with a
		// claim whose delete is pending, data goes; neither is ruled out.
		c.add("KB122", "scales %s from %d to %d: pod(s) %s stop for good (a StatefulSet stops its highest numbers)", what, sd.From, sd.To, pods)
		c.add("KB102", "the data of the pods that stop may be destroyed: kube-belay %s, so it cannot tell what happens to their PersistentVolumeClaims", safeText(sd.Unknown, 200))
		return
	case len(sd.Claims) == 0:
		c.addSev("KB122", Warn, nil, "scales %s from %d to %d: pod(s) %s stop for good (a StatefulSet stops its highest numbers); they have no PersistentVolumeClaims", what, sd.From, sd.To, pods)
		return
	case sd.ClaimsDeleted:
		c.add("KB122", "scales %s from %d to %d: pod(s) %s stop for good, and the StatefulSet controller deletes their PersistentVolumeClaim(s) %s (persistentVolumeClaimRetentionPolicy.whenScaled is Delete)", what, sd.From, sd.To, pods, nameList(claims, 5))
	default:
		c.addSev("KB122", Warn, nil, "scales %s from %d to %d: pod(s) %s stop for good (a StatefulSet stops its highest numbers); their PersistentVolumeClaim(s) %s stay (whenScaled is Retain)", what, sd.From, sd.To, pods, nameList(claims, 5))
	}
	for _, p := range sd.Claims {
		switch {
		case sd.ClaimsDeleted:
			c.claimData(p, "whenScaled is Delete: the StatefulSet controller deletes the claim when its pod stops")
		case p.Terminating:
			c.claimData(p, pendingWhy)
		}
	}
	if sd.Unknown != "" {
		c.addSev("KB109", High, nil, "kube-belay could not see everything this scale-down takes with it (%s)", safeText(sd.Unknown, 160))
	}
}

func nameList(names []string, n int) string {
	if len(names) > n {
		return safeText(strings.Join(names[:n], ", "), 400) + fmt.Sprintf(" and %d more", len(names)-n)
	}
	return safeText(strings.Join(names, ", "), 400)
}

// ---- an autoscaler owns the replicas (KB128) ---------------------------------

func (c *checker) autoscaled(before, after map[string]any) {
	if len(c.in.Autoscalers) == 0 && !c.in.AutoscalersUnknown {
		return
	}
	oldR, ok1 := kobj.Int(before, "spec", "replicas")
	newR, ok2 := kobj.Int(after, "spec", "replicas")
	if !ok1 || !ok2 || oldR == newR {
		return
	}
	if len(c.in.Autoscalers) == 0 {
		// Could not check: say so, at info (an autoscaler undoes a scale,
		// it does not make it more dangerous).
		c.addSev("KB128", Info, nil, "kube-belay could not list every HorizontalPodAutoscaler of namespace %s, so it cannot tell whether one sets the replicas of %s/%s again", safeText(c.in.Req.Namespace, 63), classify.Singular(c.in.Req.Resource), safeText(c.in.Req.Name, 120))
		return
	}
	h := c.in.Autoscalers[0]
	outside := ""
	if newR < h.Min || newR > h.Max {
		outside = fmt.Sprintf("; %d is outside its range", newR)
	}
	sev := Warn
	if newR > oldR && outside == "" {
		sev = Info // a scale up inside its range: it may scale down again, nothing stops
	}
	c.addSev("KB128", sev, nil, "HorizontalPodAutoscaler %s sets the replicas of %s/%s (between %d and %d): it changes this number again, usually within seconds, so %d → %d does not last%s",
		safeText(h.Name, 120), classify.Singular(c.in.Req.Resource), safeText(c.in.Req.Name, 120), h.Min, h.Max, oldR, newR, outside)
}

// ---- images without a fixed tag (KB123) --------------------------------------

// floatingImage says why an image reference can change under the same name
// ("" when it is pinned to a tag other than latest, or to a digest).
func floatingImage(image string) string {
	if image == "" || strings.Contains(image, "@") {
		return ""
	}
	last := image[strings.LastIndex(image, "/")+1:]
	i := strings.LastIndex(last, ":")
	switch {
	case i < 0:
		return "no tag, which means latest"
	case last[i+1:] == "latest":
		return "tag latest"
	}
	return ""
}

func (c *checker) images(before, after map[string]any) {
	path := podSpecPath(kobj.Kind(after))
	if path == nil {
		return
	}
	var parts []string
	for _, list := range []string{"initContainers", "containers"} {
		old := kobj.Slice(before, append(append([]string{}, path...), list)...)
		for _, ct := range kobj.Slice(after, append(append([]string{}, path...), list)...) {
			img := kobj.Str(ct, "image")
			why := floatingImage(img)
			if why == "" {
				continue
			}
			if oc := byName(old, kobj.Str(ct, "name")); before != nil && oc != nil && kobj.Str(oc, "image") == img {
				continue // it ran this image before the write
			}
			parts = append(parts, fmt.Sprintf("container %s runs %s (%s)", safeText(kobj.Str(ct, "name"), 63), safeText(img, 100), why))
		}
	}
	if len(parts) > 0 {
		c.add("KB123", "%s: the name can point to a different image at any time, so a restart or a new node may run code nobody chose, and a rollback has no version to go back to", strings.Join(parts, "; "))
	}
}

// ---- resources removed or lowered (KB124) ------------------------------------

func (c *checker) resources(before, after map[string]any) {
	path := podSpecPath(kobj.Kind(after))
	if path == nil || before == nil {
		return
	}
	var high, warn []string
	for _, list := range []string{"initContainers", "containers"} {
		old := kobj.Slice(before, append(append([]string{}, path...), list)...)
		for _, ct := range kobj.Slice(after, append(append([]string{}, path...), list)...) {
			oc := byName(old, kobj.Str(ct, "name"))
			if oc == nil {
				continue
			}
			name := safeText(kobj.Str(ct, "name"), 63)
			for _, res := range []string{"memory", "cpu"} {
				ol, nl := kobj.Str(oc, "resources", "limits", res), kobj.Str(ct, "resources", "limits", res)
				switch {
				case ol != "" && nl == "" && res == "memory":
					warn = append(warn, fmt.Sprintf("container %s loses its memory limit (was %s): it can use all the memory of its node, and the node then kills other pods", name, safeText(ol, 30)))
				case ol != "" && nl == "":
					warn = append(warn, fmt.Sprintf("container %s loses its cpu limit (was %s)", name, safeText(ol, 30)))
				case lower(nl, ol) && res == "memory":
					high = append(high, fmt.Sprintf("container %s: memory limit %s → %s; it is killed (OOMKilled) and restarted whenever it uses more than %s", name, safeText(ol, 30), safeText(nl, 30), safeText(nl, 30)))
				case lower(nl, ol):
					warn = append(warn, fmt.Sprintf("container %s: cpu limit %s → %s; it is slowed down above that", name, safeText(ol, 30), safeText(nl, 30)))
				}
				if or, nr := kobj.Str(oc, "resources", "requests", res), kobj.Str(ct, "resources", "requests", res); or != "" && nr == "" {
					warn = append(warn, fmt.Sprintf("container %s loses its %s request (was %s): the scheduler reserves nothing for it, and under pressure the node evicts such pods first", name, res, safeText(or, 30)))
				}
			}
		}
	}
	switch {
	case len(high) > 0:
		c.add("KB124", "%s", strings.Join(append(high, warn...), "; "))
	case len(warn) > 0:
		c.addSev("KB124", Warn, nil, "%s", strings.Join(warn, "; "))
	}
}

// lower reports whether quantity a is less than quantity b (false when
// either is not a quantity).
func lower(a, b string) bool {
	qa, err1 := resource.ParseQuantity(a)
	qb, err2 := resource.ParseQuantity(b)
	return err1 == nil && err2 == nil && qa.Cmp(qb) < 0
}

// ---- a rollout that may stop every pod at once (KB125) -----------------------

// Fenceposts resolves a Deployment's maxSurge and maxUnavailable for its
// replicas as the Deployment controller does (ResolveFenceposts): a
// percentage of surge rounds up, of unavailable rounds down, both default
// to 25%, and when both resolve to 0 unavailable becomes 1. ok is false
// when kube-belay cannot read them.
func Fenceposts(d map[string]any) (surge, unavailable int64, ok bool) {
	replicas := int64(1)
	if n, set := kobj.Int(d, "spec", "replicas"); set {
		replicas = n
	}
	return fenceposts(d, replicas)
}

func fenceposts(d map[string]any, replicas int64) (surge, unavailable int64, ok bool) {
	if kobj.Str(d, "spec", "strategy", "type") == "Recreate" {
		return 0, replicas, true
	}
	resolve := func(v any, up bool) (int64, bool) {
		if v == nil {
			v = "25%"
		}
		n, pct, ok := intOrPercent(v)
		if !ok || n < 0 {
			return 0, false
		}
		if !pct {
			return int64(n), true
		}
		x := int64(n) * replicas
		if up {
			return (x + 99) / 100, true
		}
		return x / 100, true
	}
	s, ok1 := resolve(kobj.Get(d, "spec", "strategy", "rollingUpdate", "maxSurge"), true)
	u, ok2 := resolve(kobj.Get(d, "spec", "strategy", "rollingUpdate", "maxUnavailable"), false)
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	if s == 0 && u == 0 {
		u = 1
	}
	return s, u, true
}

// allAtOnce reports whether a workload's rolling update may take every pod
// down together, and how its maxUnavailable is spelled. For a Deployment
// it resolves the fenceposts as the controller does (found in wave 3:
// replicas 1, maxSurge 0, maxUnavailable 25% resolves to 1, the only pod).
func allAtOnce(obj map[string]any) (string, bool) {
	var v any
	switch kobj.Kind(obj) {
	case "Deployment":
		if kobj.Str(obj, "spec", "strategy", "type") == "Recreate" {
			return "", false // KB115
		}
		replicas := int64(1)
		if n, set := kobj.Int(obj, "spec", "replicas"); set {
			replicas = n
		}
		if replicas < 1 {
			return "", false
		}
		_, u, ok := Fenceposts(obj)
		if !ok {
			return "", false
		}
		spelled := fmt.Sprint(kobj.Get(obj, "spec", "strategy", "rollingUpdate", "maxUnavailable"))
		if kobj.Get(obj, "spec", "strategy", "rollingUpdate", "maxUnavailable") == nil {
			spelled = "25% (the default)"
		}
		return fmt.Sprintf("%s, which resolves to %d of %d pod(s)", spelled, u, replicas), u >= replicas
	case "DaemonSet", "StatefulSet":
		if kobj.Str(obj, "spec", "updateStrategy", "type") == "OnDelete" {
			return "", false
		}
		v = kobj.Get(obj, "spec", "updateStrategy", "rollingUpdate", "maxUnavailable")
	default:
		return "", false
	}
	n, pct, ok := intOrPercent(v)
	if !ok {
		return "", false
	}
	if pct {
		return fmt.Sprintf("%d%%", n), n >= 100
	}
	replicas, set := kobj.Int(obj, "spec", "replicas")
	return fmt.Sprint(n), kobj.Kind(obj) != "DaemonSet" && set && replicas > 0 && int64(n) >= replicas
}

func (c *checker) rolloutAllAtOnce(before, after map[string]any) {
	spelled, all := allAtOnce(after)
	if !all {
		return
	}
	kind, name := strings.ToLower(kobj.Kind(after)), safeText(kobj.Name(after), 120)
	_, was := allAtOnce(before)
	switch {
	case before == nil:
		c.add("KB125", "%s/%s has maxUnavailable %s: every rollout may stop all its pods at the same time (downtime)", kind, name, spelled)
	case !was:
		c.add("KB125", "%s/%s gets maxUnavailable %s: from now on a rollout may stop all its pods at the same time (downtime)", kind, name, spelled)
	case changed(before, after, "spec", "template"):
		c.add("KB125", "the pod template of %s/%s changes and maxUnavailable is %s: this rollout may stop all its pods at the same time (downtime)", kind, name, spelled)
	}
}

// ---- finalizers removed (KB126) -----------------------------------------------

// finalizerNotes says what the well-known finalizers hold back.
var finalizerNotes = map[string]string{
	"kubernetes.io/pvc-protection":                "it keeps a claim while a pod uses it",
	"kubernetes.io/pv-protection":                 "it keeps a volume while a claim is bound to it",
	"foregroundDeletion":                          "it keeps the owner until its dependents are deleted",
	"orphan":                                      "it keeps the owner until its dependents are released",
	"service.kubernetes.io/load-balancer-cleanup": "it keeps a Service until its cloud load balancer is deleted",
	"kubernetes":                                  "it keeps a namespace until everything in it is deleted",
}

// namespaceFinalize is KB126 for a write to a namespace's /finalize
// subresource, which is how its spec.finalizers are removed: the delete of
// the namespace finishes without waiting for what is in it. The API
// server's dry run of it is not always possible, so this does not depend
// on one.
func (c *checker) namespaceFinalize() {
	r := c.in.Req
	if r.Resource != "namespaces" || r.Group != "" || r.Subresource != "finalize" {
		return
	}
	c.add("KB126", "writes the finalizers of namespace %s (its /finalize subresource): removing them finishes the delete of the namespace without waiting for what is in it, so objects and what they hold outside the cluster (volumes, load balancers) can be left behind with nothing to clean them up", safeText(r.Name, 63))
}

func (c *checker) finalizers(before, after map[string]any) {
	if before == nil {
		return
	}
	left := map[string]bool{}
	for _, f := range stringsOf(kobj.Slice(after, "metadata", "finalizers")) {
		left[f] = true
	}
	var removed []string
	for _, f := range stringsOf(kobj.Slice(before, "metadata", "finalizers")) {
		if !left[f] {
			note := ""
			if n := finalizerNotes[f]; n != "" {
				note = " (" + n + ")"
			}
			removed = append(removed, safeText(f, 120)+note)
		}
	}
	if len(removed) == 0 {
		return
	}
	what := safeText(strings.ToLower(kobj.Kind(after))+"/"+kobj.Name(after), 200)
	skipped := "whatever the finalizer was waiting to clean up or protect is skipped, and nothing does it later"
	switch {
	case kobj.Get(before, "metadata", "deletionTimestamp") == nil:
		c.add("KB126", "removes finalizer %s from %s: when it is deleted, %s", strings.Join(removed, ", "), what, skipped)
	case len(left) > 0:
		c.add("KB126", "removes finalizer %s from %s, which is being deleted (%d finalizer(s) remain): %s", strings.Join(removed, ", "), what, len(left), skipped)
	default:
		c.add("KB126", "removes the last finalizer (%s) from %s, which is being deleted: it is deleted at once, and %s", strings.Join(removed, ", "), what, skipped)
		// The write finishes the delete: what that delete takes with it.
		c.deletes()
	}
}

// ---- NetworkPolicy that denies everything (KB129) ----------------------------

// denies says which directions a NetworkPolicy closes completely for the
// pods it selects.
func denies(np map[string]any) []string {
	types := stringsOf(kobj.Slice(np, "spec", "policyTypes"))
	if len(types) == 0 {
		// The API default: Ingress, and Egress when egress rules are given.
		types = []string{"Ingress"}
		if len(kobj.Slice(np, "spec", "egress")) > 0 {
			types = append(types, "Egress")
		}
	}
	var out []string
	if contains(types, "Ingress") && len(kobj.Slice(np, "spec", "ingress")) == 0 {
		out = append(out, "incoming")
	}
	if contains(types, "Egress") && len(kobj.Slice(np, "spec", "egress")) == 0 {
		out = append(out, "outgoing")
	}
	return out
}

func (c *checker) networkPolicy(before, after map[string]any) {
	d := denies(after)
	if len(d) == 0 {
		return
	}
	if before != nil && strings.Join(denies(before), ",") == strings.Join(d, ",") && !changed(before, after, "spec", "podSelector") {
		return // it denied the same for the same pods before
	}
	who := c.selectedPods("the pods its selector matches")
	dns := ""
	if contains(d, "outgoing") {
		dns = "; outgoing includes DNS, so they cannot look up names either"
	}
	c.add("KB129", "NetworkPolicy %s allows no %s traffic for %s: where the cluster's network plugin enforces NetworkPolicy, those connections stop%s", safeText(kobj.Name(after), 120), strings.Join(d, " and no "), who, dns)
}

// ---- the default StorageClass (KB130) ----------------------------------------

func defaultClass(sc map[string]any) bool {
	an := kobj.StringMap(sc, "metadata", "annotations")
	return an["storageclass.kubernetes.io/is-default-class"] == "true" || an["storageclass.beta.kubernetes.io/is-default-class"] == "true"
}

const noDefaultClass = "PersistentVolumeClaims that name no class then stay Pending, and the pods that wait for them do not start"

func (c *checker) storageClass(before, after map[string]any) {
	if before != nil && defaultClass(before) && !defaultClass(after) {
		c.add("KB130", "StorageClass %s stops being the default: unless another class is the default, %s", safeText(kobj.Name(after), 120), noDefaultClass)
	}
}

// ---- deletes judged by what is deleted (KB127, KB130, KB155) -----------------

// builtinGroups are the API groups Kubernetes itself serves. A resource of
// any other group is a custom resource (or an aggregated API).
var builtinGroups = map[string]bool{
	"": true, "apps": true, "batch": true, "autoscaling": true, "policy": true, "rbac.authorization.k8s.io": true,
	"networking.k8s.io": true, "storage.k8s.io": true, "coordination.k8s.io": true, "discovery.k8s.io": true,
	"events.k8s.io": true, "node.k8s.io": true, "scheduling.k8s.io": true, "certificates.k8s.io": true,
	"admissionregistration.k8s.io": true, "apiextensions.k8s.io": true, "apiregistration.k8s.io": true,
	"authentication.k8s.io": true, "authorization.k8s.io": true, "flowcontrol.apiserver.k8s.io": true,
	"resource.k8s.io": true, "internal.apiserver.k8s.io": true, "storagemigration.k8s.io": true,
}

// BuiltinGroup reports whether Kubernetes itself serves the API group.
func BuiltinGroup(group string) bool { return builtinGroups[group] }

// deleteKinds are the delete rules that look at what is deleted, not at
// what goes with it (KB127, KB130, KB132, KB134, KB137,
// KB138, KB145, KB155).
func (c *checker) deleteKinds() {
	r := c.in.Req
	if r.IsEviction() || r.Subresource != "" {
		return
	}
	var objs []map[string]any
	if r.Verb == "deletecollection" {
		for _, it := range kobj.Slice(c.in.Sim.After, "items") {
			if m, ok := it.(map[string]any); ok {
				objs = append(objs, m)
			}
		}
	} else if c.in.Sim.Before != nil {
		objs = append(objs, c.in.Sim.Before)
	}
	if !builtinGroups[r.Group] {
		what := classify.Singular(r.Resource) + "." + r.Group
		n := ""
		if r.Verb == "deletecollection" {
			n = fmt.Sprintf(" (%d of them)", len(objs))
		}
		c.add("KB155", "kube-belay does not know what a %s does when it is deleted%s: it is a custom resource, and its controller may delete things outside the cluster (a cloud database, a DNS record, a load balancer) or objects in it that no owner reference shows", safeText(what, 160), n)
	}
	if gatewayKinds[r.GroupResource()] {
		c.routesDeleted(objs)
	}
	switch r.GroupResource() {
	case "networking.k8s.io/ingresses":
		c.routesDeleted(objs)
	case "configmaps", "secrets", "serviceaccounts":
		c.usedDeleted(objs)
	case "rbac.authorization.k8s.io/roles", "rbac.authorization.k8s.io/clusterroles",
		"rbac.authorization.k8s.io/rolebindings", "rbac.authorization.k8s.io/clusterrolebindings":
		c.accessDeleted(objs)
	case "storage.k8s.io/storageclasses":
		var names []string
		for _, o := range objs {
			if defaultClass(o) {
				names = append(names, kobj.Name(o))
			}
		}
		if len(names) > 0 {
			c.add("KB130", "deletes the default StorageClass %s: unless another class is the default, %s", nameList(names, 3), noDefaultClass)
		}
	case "networking.k8s.io/networkpolicies":
		c.networkPolicyDeleted(objs)
	case "admissionregistration.k8s.io/validatingwebhookconfigurations":
		c.webhookConfigDeleted(objs, "ValidatingWebhookConfiguration")
	case "admissionregistration.k8s.io/mutatingwebhookconfigurations":
		c.webhookConfigDeleted(objs, "MutatingWebhookConfiguration")
	case "admissionregistration.k8s.io/validatingadmissionpolicies":
		c.admissionDeleted(objs, "ValidatingAdmissionPolicy", "the API server no longer evaluates its rules")
	case "admissionregistration.k8s.io/validatingadmissionpolicybindings":
		c.admissionDeleted(objs, "ValidatingAdmissionPolicyBinding", "the policy it names is no longer applied")
	case "nodes":
		c.nodeDeleted(objs)
	case "policy/poddisruptionbudgets":
		var names []string
		for _, o := range objs {
			names = append(names, kobj.Name(o))
		}
		sort.Strings(names)
		if len(names) == 0 {
			return
		}
		guarded := "the pods it guards"
		if s := c.in.Selected; s != nil && s.Known && len(names) == 1 {
			guarded = fmt.Sprintf("the %d pod(s) it guards", s.Pods)
		}
		c.add("KB127", "deletes PodDisruptionBudget %s: a node drain or a cluster upgrade may then evict %s all at the same time", nameList(names, 3), guarded)
	}
}
