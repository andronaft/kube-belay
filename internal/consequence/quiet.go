package consequence

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
)

// Quiet mode (serve --policy quiet) lets a write through without a prompt
// only when the dry run, compared with the stored object, is recognised as
// exactly one of four changes, and nothing else in the object changed. A
// write never passes because no rule fired: it passes because its whole
// diff was recognised. Everything here says no unless it can say yes.

// Quiet shapes.
const (
	ShapeAnnotation = "annotation"     // a plain annotation added, changed or removed
	ShapeScaleUp    = "scale-up"       // more replicas on a Deployment no autoscaler targets
	ShapeImageTag   = "image-tag"      // one pinned tag of the same repository to another
	ShapeConfigData = "configmap-data" // data or binaryData of an ordinary ConfigMap
)

// QuietVerdict is what quiet mode makes of one write.
type QuietVerdict struct {
	// Shape is set when the write passes quietly: which of the four
	// changes it is.
	Shape string
	// What is the change in words, for the serve line and the log
	// ("image tag nginx:1.25 → nginx:1.26").
	What string
	// Why says why it is asked ("" when it passes).
	Why string
}

// Pass reports whether the write passes quietly.
func (v QuietVerdict) Pass() bool { return v.Shape != "" }

// asks is the verdict "asked, because …"; the text holds names from the
// agent and the cluster, so it is made visible and cut.
func asks(format string, args ...any) QuietVerdict {
	return QuietVerdict{Why: safeText(fmt.Sprintf(format, args...), 300)}
}

// LastApplied is kubectl's record of the last applied manifest.
const LastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// ScaleUpMaxFactor and ScaleUpMaxStep bound a quiet scale up: at most twice
// the replicas, and at most ten more. Limits kube-belay chose, not a proof.
const (
	ScaleUpMaxFactor = 2
	ScaleUpMaxStep   = 10
)

// Quiet decides whether a simulated write passes in quiet mode. in is the
// input the rules saw (in.Autoscalers and in.AutoscalersRead for a scale
// up), findings what they found.
func Quiet(in *Input, findings []Finding) QuietVerdict {
	r, sim := in.Req, in.Sim
	switch {
	case r == nil || sim == nil:
		return asks("nothing is known about it")
	case r.Class != classify.Write:
		return asks("it is not a plain write (%s)", r.Class)
	case r.Verb != "patch" && r.Verb != "update":
		return asks("quiet mode covers changes to existing objects only, and this is a %s", r.Verb)
	case r.Aggregated != "":
		return asks("it goes to an aggregated API, whose dry run kube-belay does not trust")
	case r.Subresource != "" && r.Subresource != "scale":
		return asks("it writes the subresource /%s", r.Subresource)
	case r.Namespace == "":
		return asks("the object is not in a namespace")
	case SystemNamespace(r.Namespace):
		return asks("namespace %s belongs to the cluster or its tooling", r.Namespace)
	case sim.Err != nil || sim.Untrusted:
		return asks("the dry run did not finish")
	case sim.Rejected != nil:
		return asks("the API server refused it in the dry run")
	case sim.Before == nil || sim.After == nil || r.Creates:
		return asks("it would create an object")
	}
	if kobj.Get(sim.Before, "metadata", "deletionTimestamp") != nil {
		return asks("the object is being deleted")
	}
	for _, f := range findings {
		if len(f.Possible) > 0 {
			return asks("kube-belay could not check everything (%s)", f.ID)
		}
		if f.Severity.Rank() > Info.Rank() {
			return asks("%s fired (%s)", f.ID, f.Severity)
		}
	}
	if why := ownersGrow(sim.Before, sim.After); why != "" {
		return asks("%s", why)
	}
	gr := r.GroupResource()
	b, a := quietCopy(sim.Before, gr, r.Subresource), quietCopy(sim.After, gr, r.Subresource)
	var paths []qpath
	qdiff(b, a, nil, &paths)
	if len(paths) == 0 {
		return asks("kube-belay sees no change it can name")
	}
	// kubectl apply's record of the manifest may change along with the
	// shape, by the same fields to the same values; nothing else.
	var la *qpath
	rest := paths[:0:0]
	for i := range paths {
		if paths[i].is("metadata", "annotations", LastApplied) {
			la = &paths[i]
			continue
		}
		rest = append(rest, paths[i])
	}
	if len(rest) == 0 {
		return asks("only kubectl's last-applied record changes")
	}
	v := shapeOf(in, gr, rest, findings)
	if !v.Pass() {
		return v
	}
	if la != nil {
		if why := lastAppliedFollows(sim.Before, sim.After, rest); why != "" {
			return asks("%s", why)
		}
	}
	return v
}

// shapeOf recognises the changed paths as one shape.
func shapeOf(in *Input, gr string, paths []qpath, findings []Finding) QuietVerdict {
	r, before, after := in.Req, in.Sim.Before, in.Sim.After
	allowed := map[string]bool{}
	var v QuietVerdict
	switch {
	case all(paths, func(p qpath) bool { return len(p) == 3 && p[0] == "metadata" && p[1] == "annotations" }):
		if r.Subresource != "" || !annotatedKinds[gr] {
			return asks("annotations are quiet only on Deployments, StatefulSets, DaemonSets and ConfigMaps")
		}
		var keys []string
		for _, p := range paths {
			if why := ServiceAnnotation(p[2]); why != "" {
				return asks("annotation %s %s", p[2], why)
			}
			keys = append(keys, p[2])
		}
		if gr == "configmaps" {
			if why := specialConfigMap(r.Namespace, kobj.Name(after)); why != "" {
				return asks("%s", why)
			}
		}
		v = QuietVerdict{Shape: ShapeAnnotation, What: "annotation " + strings.Join(keys, ", ")}
	case len(paths) == 1 && paths[0].is("spec", "replicas"):
		if gr != "apps/deployments" {
			return asks("a quiet scale up is for Deployments only (a StatefulSet adds members and volumes)")
		}
		from, ok1 := kobj.Int(before, "spec", "replicas")
		to, ok2 := kobj.Int(after, "spec", "replicas")
		switch {
		case !ok1 || !ok2:
			return asks("the replicas could not be read")
		case to <= from:
			return asks("replicas do not go up (%d → %d)", from, to)
		case !in.AutoscalersRead:
			return asks("the HorizontalPodAutoscalers could not be read, so one may own these replicas")
		case len(in.Autoscalers) > 0:
			return asks("HorizontalPodAutoscaler %s targets it", in.Autoscalers[0].Name)
		case from < 1:
			return asks("the Deployment is scaled to 0 now; starting it again is asked")
		case to > from*ScaleUpMaxFactor || to-from > ScaleUpMaxStep:
			return asks("replicas %d → %d is more than quiet mode allows (at most ×%d and +%d)", from, to, ScaleUpMaxFactor, ScaleUpMaxStep)
		}
		v = QuietVerdict{Shape: ShapeScaleUp, What: fmt.Sprintf("replicas %d → %d", from, to)}
	case all(paths, imagePath):
		if r.Subresource != "" || !templateKinds[gr] {
			return asks("a quiet image change is for Deployments, StatefulSets and DaemonSets only")
		}
		var parts []string
		for _, p := range paths {
			ov, _ := qget(before, p)
			nv, _ := qget(after, p)
			o, _ := ov.(string)
			n, _ := nv.(string)
			if why := sameRepoPinned(o, n); why != "" {
				return asks("image %s → %s: %s", o, n, why)
			}
			parts = append(parts, o+" → "+n)
		}
		allowed["KB116"] = true
		v = QuietVerdict{Shape: ShapeImageTag, What: "image tag " + strings.Join(parts, ", ")}
	case all(paths, func(p qpath) bool { return len(p) == 2 && (p[0] == "data" || p[0] == "binaryData") }):
		if gr != "configmaps" || r.Subresource != "" {
			return asks("only a ConfigMap's data is quiet")
		}
		if why := specialConfigMap(r.Namespace, kobj.Name(after)); why != "" {
			return asks("%s", why)
		}
		var keys []string
		for _, p := range paths {
			keys = append(keys, p[0]+"."+p[1])
		}
		v = QuietVerdict{Shape: ShapeConfigData, What: "ConfigMap " + strings.Join(keys, ", ")}
	default:
		return asks("it changes %s, which is not one quiet change", describePaths(paths))
	}
	for _, f := range findings {
		if !allowed[f.ID] {
			return asks("%s fired", f.ID)
		}
	}
	return v
}

// annotatedKinds may change annotations quietly: kinds whose own
// controllers act on no annotation outside the service prefixes. Services
// (load balancer controllers, external-dns), Ingresses, Pods (meshes,
// backup hooks), Namespaces, Secrets, ServiceAccounts (cloud identities)
// and custom resources (their operators) are asked.
var annotatedKinds = map[string]bool{"apps/deployments": true, "apps/statefulsets": true, "apps/daemonsets": true, "configmaps": true}

// templateKinds may change an image tag quietly.
var templateKinds = map[string]bool{"apps/deployments": true, "apps/statefulsets": true, "apps/daemonsets": true}

func imagePath(p qpath) bool {
	return len(p) == 6 && p[0] == "spec" && p[1] == "template" && p[2] == "spec" &&
		(p[3] == "containers" || p[3] == "initContainers") && isIndex(p[4]) && p[5] == "image"
}

func isIndex(s string) bool {
	i, err := strconv.Atoi(s)
	return err == nil && i >= 0 && strconv.Itoa(i) == s
}

// ---- the copy that is compared ----------------------------------------------

// quietCopy is the object without the fields the API server changes on
// every write and that carry no instruction for anyone:
//
//   - metadata.resourceVersion: a new one on every write;
//   - metadata.generation: the server counts spec changes in it;
//   - metadata.managedFields: compared on its own (ownersGrow);
//   - status, only where the write cannot change it (Deployments,
//     StatefulSets and DaemonSets have a status subresource, and a /scale
//     answer carries the workload's status): a controller may write it
//     between kube-belay's read and its dry run.
//
// Everything else counts: labels, ownerReferences, finalizers, the uid,
// empty against absent.
func quietCopy(obj map[string]any, gr, sub string) map[string]any {
	b, _ := json.Marshal(obj)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	if md := kobj.Map(c, "metadata"); md != nil {
		delete(md, "resourceVersion")
		delete(md, "generation")
		delete(md, "managedFields")
	}
	if sub == "scale" || templateKinds[gr] {
		delete(c, "status")
	}
	return c
}

// qpath is a path in an object: map keys and list indexes.
type qpath []string

func (p qpath) is(parts ...string) bool { return reflect.DeepEqual([]string(p), parts) }

func (p qpath) String() string { return strings.Join(p, ".") }

// key is the path as a map key: its parts cannot run together, as they can
// in String when a key holds a dot.
func (p qpath) key() string { return strings.Join(p, "\x00") }

func all(ps []qpath, f func(qpath) bool) bool {
	for _, p := range ps {
		if !f(p) {
			return false
		}
	}
	return len(ps) > 0
}

func describePaths(ps []qpath) string {
	var s []string
	for i, p := range ps {
		if i == 4 {
			s = append(s, fmt.Sprintf("and %d more", len(ps)-4))
			break
		}
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

// qdiff lists every path where b and a differ, exactly: maps key by key
// (a key one side lacks is named; when the other side holds a non-empty
// map there, each key of that map is named instead), lists of the same
// length index by index, a list whose length changes as a whole. A missing
// value and an empty one differ.
func qdiff(b, a any, path qpath, out *[]qpath) {
	at := func(k string) qpath { return append(append(qpath{}, path...), k) }
	bm, bIsMap := b.(map[string]any)
	am, aIsMap := a.(map[string]any)
	if bIsMap && aIsMap {
		keys := map[string]bool{}
		for k := range bm {
			keys[k] = true
		}
		for k := range am {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			bv, bok := bm[k]
			av, aok := am[k]
			switch {
			case bok && aok:
				qdiff(bv, av, at(k), out)
			case aok && nonEmptyMap(av):
				qdiff(map[string]any{}, av, at(k), out)
			case bok && nonEmptyMap(bv):
				qdiff(bv, map[string]any{}, at(k), out)
			default:
				*out = append(*out, at(k))
			}
		}
		return
	}
	bl, bIsList := b.([]any)
	al, aIsList := a.([]any)
	if bIsList && aIsList && len(bl) == len(al) {
		for i := range bl {
			qdiff(bl[i], al[i], at(strconv.Itoa(i)), out)
		}
		return
	}
	if !reflect.DeepEqual(b, a) {
		*out = append(*out, append(qpath{}, path...))
	}
}

func nonEmptyMap(v any) bool { m, ok := v.(map[string]any); return ok && len(m) > 0 }

// qget is the value at a path (map keys and list indexes), and whether it
// is there.
func qget(v any, p qpath) (any, bool) {
	for _, k := range p {
		switch c := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = c[k]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(c) {
				return nil, false
			}
			v = c[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// ---- field owners ---------------------------------------------------------

// ownersGrow says why a change of metadata.managedFields is not quiet: a
// server-side apply manager (operation Apply) that gains a field, or a new
// one. Such a manager removes the fields it owns when a later apply of its
// leaves them out, so a write that hands it fields can make the next apply
// delete them. Update managers only record who wrote a field last; they
// may change, and an Apply manager may lose fields (it then removes less).
func ownersGrow(before, after map[string]any) string {
	type entry struct{ fields map[string]bool }
	key := func(e any) string {
		return kobj.Str(e, "manager") + "\x00" + kobj.Str(e, "operation") + "\x00" + kobj.Str(e, "subresource") + "\x00" + kobj.Str(e, "apiVersion")
	}
	old := map[string]map[string]bool{}
	for _, e := range kobj.Slice(before, "metadata", "managedFields") {
		if kobj.Str(e, "operation") == "Apply" {
			old[key(e)] = fieldSet(kobj.Get(e, "fieldsV1"))
		}
	}
	for _, e := range kobj.Slice(after, "metadata", "managedFields") {
		if kobj.Str(e, "operation") != "Apply" {
			continue
		}
		if t := kobj.Str(e, "fieldsType"); t != "" && t != "FieldsV1" {
			return "a field owner has fields kube-belay cannot read (" + t + ")"
		}
		was, ok := old[key(e)]
		if !ok {
			return fmt.Sprintf("server-side apply makes %s an owner of fields; a later apply of its can remove them", kobj.Str(e, "manager"))
		}
		for f := range fieldSet(kobj.Get(e, "fieldsV1")) {
			if !was[f] {
				return fmt.Sprintf("server-side apply gives %s more fields to own (%s); a later apply of its can remove them", kobj.Str(e, "manager"), strings.TrimPrefix(f, "."))
			}
		}
	}
	return ""
}

// fieldSet is every node of a fieldsV1 tree, as a path.
func fieldSet(v any) map[string]bool {
	out := map[string]bool{}
	var walk func(any, string)
	walk = func(v any, p string) {
		m, _ := v.(map[string]any)
		for k, c := range m {
			q := p + "." + k
			out[q] = true
			walk(c, q)
		}
	}
	walk(v, "")
	return out
}

// ---- kubectl apply's record ------------------------------------------------

// lastAppliedFollows says why a change of the last-applied annotation is
// not quiet ("" when it changes exactly the fields the write changes, to
// the same values). kubectl apply compares the next manifest with this
// record and deletes what the record has and the manifest lacks, so a
// record the write rewrote freely could make the next apply delete fields.
func lastAppliedFollows(before, after map[string]any, changed []qpath) string {
	var ob, oa map[string]any
	sb := kobj.Str(before, "metadata", "annotations", LastApplied)
	sa := kobj.Str(after, "metadata", "annotations", LastApplied)
	if sb == "" || sa == "" || json.Unmarshal([]byte(sb), &ob) != nil || json.Unmarshal([]byte(sa), &oa) != nil || ob == nil || oa == nil {
		return "kubectl's last-applied record is written or removed, not only updated"
	}
	var paths []qpath
	qdiff(ob, oa, nil, &paths)
	want := map[string]bool{}
	for _, p := range changed {
		want[p.key()] = true
	}
	for _, p := range paths {
		lv, lok := qget(oa, p)
		ov, ook := qget(after, p)
		if !want[p.key()] || lok != ook || !reflect.DeepEqual(lv, ov) {
			return "kubectl's last-applied record changes in " + p.String() + ", which is not what the write changes"
		}
	}
	return ""
}

// ---- annotations ------------------------------------------------------------

// serviceDomains are annotation prefixes (the part before the slash, and
// every subdomain of it) that Kubernetes, Helm and common controllers act
// on. The list cannot be complete; see servicePrefixWords too.
var serviceDomains = []string{
	// Kubernetes itself and kubectl (deployment.kubernetes.io, kubectl.kubernetes.io,
	// service.beta.kubernetes.io for cloud load balancers, *.ingress.kubernetes.io,
	// external-dns.alpha.kubernetes.io, cluster-autoscaler.kubernetes.io …).
	"kubernetes.io", "k8s.io", "x-k8s.io", "k8s.aws",
	// Helm: release ownership (meta.helm.sh) and helm.sh/resource-policy (keep on uninstall), hooks.
	"helm.sh",
	// GitOps and deployment tools: they sync, prune, ignore or restart by annotation.
	"argoproj.io", "fluxcd.io", "weave.works", "k14s.io", "carvel.dev", "cattle.io", "rancher.io", "rancher.com",
	"spinnaker.io", "tekton.dev", "pulumi.com", "keel.sh", "stakater.com", "pusher.com", "kustomize.io", "werf.io", "kluctl.io",
	// Meshes, ingress and gateways, load balancers, DNS.
	"istio.io", "linkerd.io", "traefik.io", "containo.us", "konghq.com", "haproxy.org", "haproxy.com", "nginx.org", "nginx.com",
	"getambassador.io", "projectcontour.io", "heptio.com", "universe.tf", "cilium.io", "projectcalico.org", "tigera.io", "cncf.io",
	"envoyproxy.io", "solo.io", "consul.hashicorp.com",
	// Cloud providers and their identities.
	"amazonaws.com", "amazon.com", "aws", "gke.io", "google.com", "googleapis.com", "azure.com", "microsoft.com", "azure.workload.identity",
	"digitalocean.com", "oracle.com", "ibm.com", "alibabacloud.com", "aliyun.com", "linode.com", "hetzner.cloud", "openstack.org",
	// Secrets, certificates, policy, backup, scaling, observability that injects or acts.
	"hashicorp.com", "external-secrets.io", "cert-manager.io", "kyverno.io", "gatekeeper.sh", "openpolicyagent.org", "velero.io",
	"karpenter.sh", "keda.sh", "kubevirt.io", "kruise.io", "crossplane.io", "knative.dev", "dapr.io", "openshift.io", "redhat.com",
	"datadoghq.com", "prometheus.io", "opentelemetry.io", "jaegertracing.io", "dynatrace.com", "newrelic.com", "elastic.co", "grafana.com",
	"fluentbit.io", "sumologic.com", "splunk.com", "instana.io",
}

// servicePrefixWords: a prefix that contains one of these is treated as a
// tool's, whatever its domain ("when unsure, it asks").
var servicePrefixWords = []string{
	"kube", "k8s", "helm", "argo", "flux", "istio", "linkerd", "mesh", "sidecar", "inject", "reload", "restart",
	"ingress", "gateway", "loadbalancer", "load-balancer", "dns", "cloud", "aws", "eks", "gke", "gcp", "google", "azure", "aks",
	"vault", "secret", "cert", "backup", "velero", "autoscal", "scale", "rollout", "deploy", "policy", "admission", "webhook",
	"operator", "controller", "monitor", "prometheus", "datadog", "otel", "telemetry", "trac", "network", "security", "rbac",
	"auth", "iam", "identity", "gitops", "sync", "prune", "keel", "wave", "kapp", "kustomize", "cattle", "rancher", "openshift",
}

var annotationKey = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)

// inertAnnotations are keys under a service prefix that nothing acts on:
// kubernetes.io/change-cause is copied by the Deployment controller to the
// new ReplicaSet and shown by `kubectl rollout history`, nothing more.
var inertAnnotations = map[string]bool{"kubernetes.io/change-cause": true}

// ServiceAnnotation says why an annotation key is not quiet ("" when it
// is outside every service prefix kube-belay knows).
func ServiceAnnotation(key string) string {
	if inertAnnotations[key] {
		return ""
	}
	if !annotationKey.MatchString(key) {
		return "is not a plain annotation key"
	}
	prefix, _, found := strings.Cut(key, "/")
	if !found {
		return ""
	}
	prefix = strings.ToLower(prefix)
	for _, d := range serviceDomains {
		if prefix == d || strings.HasSuffix(prefix, "."+d) {
			return "has the prefix " + prefix + ", which a controller may act on"
		}
	}
	for _, w := range servicePrefixWords {
		if strings.Contains(prefix, w) {
			return "has the prefix " + prefix + ", which looks like a tool's (it contains " + w + ")"
		}
	}
	return ""
}

// ---- images ---------------------------------------------------------------

var pinnedTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// splitImage splits [registry/]repository[:tag][@digest].
func splitImage(image string) (repo, tag, digest string) {
	if i := strings.Index(image, "@"); i >= 0 {
		image, digest = image[:i], image[i+1:]
	}
	slash := strings.LastIndex(image, "/")
	if c := strings.LastIndex(image, ":"); c > slash {
		image, tag = image[:c], image[c+1:]
	}
	return image, tag, digest
}

// sameRepoPinned says why old → new is not a quiet tag change ("" when
// it is): both must be the same repository, written the same way, each
// with a tag that is pinned (not latest or a word like stable, with a
// digit in it), and no digest. A digest is pinned too, but with one the
// tag a person reads is not what runs, and a digest says nothing to a
// reader; it is asked.
func sameRepoPinned(old, cur string) string {
	ro, to, do := splitImage(old)
	rn, tn, dn := splitImage(cur)
	switch {
	case do != "" || dn != "":
		return "a digest is asked"
	case ro != rn:
		return "the registry or repository changes"
	case to == "" || tn == "":
		return "no tag (latest)"
	case !pinnedTag.MatchString(to) || !pinnedTag.MatchString(tn):
		return "not a plain tag"
	case strings.Contains(strings.ToLower(to), "latest") || strings.Contains(strings.ToLower(tn), "latest"):
		return "a tag that moves"
	case !strings.ContainsAny(to, "0123456789") || !strings.ContainsAny(tn, "0123456789"):
		return "a tag without a version number"
	case to == tn:
		return "the tag does not change"
	}
	return ""
}

// ---- namespaces and ConfigMaps ----------------------------------------------

// systemNamespaceWords: a namespace whose name contains one of these
// belongs to the cluster or its tooling, for quiet mode.
var systemNamespaceWords = []string{
	"kube", "system", "openshift", "cattle", "istio", "linkerd", "argo", "flux", "cert-manager", "ingress", "gateway",
	"monitoring", "prometheus", "grafana", "vault", "external-secrets", "velero", "karpenter", "keda", "calico", "tigera",
	"cilium", "kyverno", "gatekeeper", "operator", "crossplane", "knative", "tekton", "local-path", "metallb",
}

// SystemNamespace reports whether quiet mode treats ns as the cluster's
// or its tooling's: every write there is asked.
func SystemNamespace(ns string) bool {
	l := strings.ToLower(ns)
	for _, w := range systemNamespaceWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// specialConfigMapNames are ConfigMaps the cluster or a tool reads, in any
// namespace (KB121's list and more): changing their data changes who may
// do what, or how the cluster routes, resolves or trusts.
var specialConfigMapNames = map[string]bool{
	"aws-auth": true, "coredns": true, "coredns-custom": true, "kube-proxy": true, "kubeadm-config": true, "kubelet-config": true,
	"extension-apiserver-authentication": true, "cluster-info": true, "kube-root-ca.crt": true, "amazon-vpc-cni": true,
	"argocd-cm": true, "argocd-rbac-cm": true, "argocd-cmd-params-cm": true, "istio": true, "istio-sidecar-injector": true,
	"ingress-nginx-controller": true, "nginx-configuration": true, "kyverno": true, "config-features": true, "cluster-autoscaler-status": true,
}

var specialConfigMapWords = []string{"auth", "rbac", "kube", "coredns", "istio", "argocd", "ingress", "ca.crt", "ca-bundle", "trust", "cert",
	"policy", "webhook", "admission", "cluster-", "aws-", "amazon-", "azure-", "gke-", "mesh", "iam"}

// specialConfigMap says why a ConfigMap is not quiet ("").
func specialConfigMap(ns, name string) string {
	l := strings.ToLower(name)
	if specialConfigMapNames[l] {
		return "ConfigMap " + name + " is one the cluster or a tool reads"
	}
	for _, w := range specialConfigMapWords {
		if strings.Contains(l, w) {
			return "ConfigMap " + name + " is named like one the cluster or a tool reads (it contains " + w + ")"
		}
	}
	return ""
}
