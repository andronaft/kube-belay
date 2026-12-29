// Package consequence turns a dry run and a blast radius into findings:
// plain-words statements about what a write really does. Every rule is
// code over facts; no model is involved.
package consequence

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strings"

	"github.com/andronaft/kube-belay/internal/blast"
	"github.com/andronaft/kube-belay/internal/classify"
	"github.com/andronaft/kube-belay/internal/kobj"
	"github.com/andronaft/kube-belay/internal/simulate"
	"github.com/andronaft/kube-belay/internal/textsafe"
)

// Severity of a finding.
type Severity string

const (
	Info     Severity = "info"
	Warn     Severity = "warn"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Rank orders severities: info 1 … critical 4; unknown 0.
func (s Severity) Rank() int {
	switch s {
	case Info:
		return 1
	case Warn:
		return 2
	case High:
		return 3
	case Critical:
		return 4
	}
	return 0
}

// Finding is one consequence of a write.
type Finding struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"sev"`
	Message  string   `json:"msg"`
	// Possible lists the rules kube-belay could not rule out because it
	// could not see the whole effect (KB152 consequence-unknown, KB109
	// blast-incomplete). The policy treats them as found: a `when` rule on
	// KB102 still applies when data loss could not be ruled out.
	Possible []string `json:"possible,omitempty"`
}

// RuleInfo describes a rule.
type RuleInfo struct {
	ID          string
	Name        string
	Severity    Severity
	Description string
}

// Rules lists every rule kube-belay ships. Each has tests.
var Rules = []RuleInfo{
	{"KB101", "delete-namespace", Critical, "Deleting a Namespace deletes everything in it; the finding counts the objects by kind."},
	{"KB102", "delete-data", Critical, "A PVC or PV is deleted and its volume has reclaim policy Delete, so the data is destroyed: directly, with its owner or namespace, by a StatefulSet scale-down with whenScaled Delete, by removing the last finalizer of a claim that is being deleted, or because the write stops the last pod a claim that is already being deleted was waiting for."},
	{"KB103", "delete-crd", Critical, "Deleting a CustomResourceDefinition deletes every object of that kind in every namespace."},
	{"KB104", "stops-pods", High, "A delete stops pods (directly or by cascade)."},
	{"KB105", "breaks-traffic", High, "A delete leaves a Service with no pods behind it, or deletes a Service that has pods behind it."},
	{"KB106", "blast-size", High, "A delete removes more objects than the threshold (default 10)."},
	{"KB107", "orphans", Info, "propagationPolicy Orphan leaves dependents running without an owner."},
	{"KB108", "finalizers", Info, "The object has finalizers and may stay Terminating."},
	{"KB109", "blast-incomplete", Critical, "kube-belay could not see everything a delete takes with it (time budget, a refused list). Critical when data loss cannot be ruled out, high otherwise; the rules it could not check count as found for the policy."},
	{"KB111", "selector-change", High, "A workload's spec.selector cannot change; the API server refuses it. Deleting and recreating the workload to get around it stops its pods."},
	{"KB112", "immutable-field", High, "An immutable field is changed (StatefulSet volumeClaimTemplates, Job template, Service clusterIP, PVC class, immutable ConfigMap/Secret …); the API server refuses it."},
	{"KB113", "traffic-change", High, "A Service's selector or ports change: traffic moves, and the finding counts the pods behind it before and after."},
	{"KB114", "scale-down", High, "Replicas go to 0, or drop by half or more, on the object or through /scale."},
	{"KB115", "recreate-rollout", High, "The pod template changes on a Deployment with strategy Recreate: all pods stop before new ones start."},
	{"KB116", "rolling-restart", Info, "The pod template changes: a rolling restart of the workload's pods (image changes are named); or a paused Deployment is resumed, which rolls out whatever was changed while it was paused."},
	{"KB117", "pdb-block", High, "A PodDisruptionBudget allows no voluntary disruption (maxUnavailable 0 or 0%, minAvailable 100%, however spelled) or selects every pod of its namespace: node drains and cluster upgrades stop at those pods."},
	{"KB118", "removes-container-or-port", High, "A container or an init container is removed from a Pod or from the pod template of a Deployment, ReplicaSet, StatefulSet, DaemonSet, Job or CronJob: that process stops (on the next rollout, or in the jobs a CronJob creates from now on). Warn when only a named container port is removed: a Service that targets that name no longer has it. Adding a container or a port, reordering, an image change, and a port with no name do not fire."},
	{"KB119", "exposure", High, "A Service is made reachable from outside its pods' usual path: type LoadBalancer, NodePort or ExternalName, externalIPs (with them every pod's traffic to those addresses goes to the Service, CVE-2020-8554), or a change of type, externalIPs, load balancer source ranges or external name; a Service named kubernetes (outside default) or kube-dns (outside kube-system) is created, which pods of its namespace take for the API server or DNS; an Ingress is created, or its hosts, TLS or backends change; an EndpointSlice or Endpoints is written that sets where an existing or future Service's traffic goes (high when it names addresses that are not pods, or is not the controller's); a Gateway API Gateway or route (HTTPRoute, GRPCRoute, TCPRoute, TLSRoute, UDPRoute) is written."},
	{"KB120", "autoscaler-limits", High, "A HorizontalPodAutoscaler is created (from then on it sets the target's replicas, down too), or its minimum or maximum goes down, or its target or its metrics (what it scales on, and at which value) change."},
	{"KB121", "cluster-config", High, "A ConfigMap the cluster itself reads is created, changed or deleted: aws-auth (critical: on EKS it maps IAM identities to groups such as system:masters), coredns, kube-proxy, kubeadm-config, kubelet-config, extension-apiserver-authentication in kube-system, cluster-info in kube-public."},
	{"KB122", "statefulset-scale-down", High, "A StatefulSet is scaled down: the pods with the highest numbers stop for good (named), and with persistentVolumeClaimRetentionPolicy.whenScaled Delete the controller deletes their claims (named; KB102 says which data goes). Warn when the claims stay or there are none."},
	{"KB123", "floating-image", Warn, "A container is created with, or changed to, an image with the tag latest or no tag: the name can point to a different image at any time."},
	{"KB124", "resources-lowered", High, "A container's memory limit goes down (it is OOM-killed above the new limit). Warn when a memory or cpu limit or request is removed, or a cpu limit goes down."},
	{"KB125", "rollout-all-at-once", High, "A Deployment, StatefulSet or DaemonSet has maxUnavailable 100% (or, as a number, at least its replicas; for a Deployment maxSurge and maxUnavailable are resolved as its controller does): a rollout may stop all its pods at the same time. Fires when the object is created so, when the setting changes to it, and when the pod template changes with it in place."},
	{"KB126", "finalizer-removed", High, "A finalizer is removed from an object: the cleanup or protection it stands for is skipped. Removing the last one from an object that is being deleted deletes it at once; that delete is then judged like any other (KB102, KB104 …)."},
	{"KB127", "pdb-removed", Warn, "A PodDisruptionBudget is deleted: a node drain or a cluster upgrade may then evict the pods it guarded all at once (counted)."},
	{"KB128", "autoscaler-override", Warn, "Replicas are set by hand on a workload a HorizontalPodAutoscaler targets: the autoscaler changes the number again within seconds."},
	{"KB129", "network-deny-all", High, "A NetworkPolicy is created or changed so that it allows no incoming or no outgoing traffic for the pods it selects (counted; every pod of the namespace when its selector is empty)."},
	{"KB130", "default-storageclass", High, "The default StorageClass is deleted or loses its default annotation: claims that name no class stay Pending."},
	{"KB131", "rbac-escalation", Critical, "A binding grants a powerful role (cluster-admin, admin, edit, or any role whose rules are dangerous) or binds a broad group (system:authenticated, system:serviceaccounts, system:unauthenticated); or a Role or ClusterRole gains dangerous rules (*, escalate, bind, impersonate, pods/exec or attach (create or get), pods/ephemeralcontainers, serviceaccounts/token, nodes/proxy, CSR approval, webhook configurations, nonResourceURLs *) or an aggregate-to-admin/edit/view label. Reading Secrets, creating pods or workloads (they run as any service account of the namespace) and changing nodes are reported as high."},
	{"KB132", "guardrail-change", High, "A guardrail is removed or weakened. High: a NetworkPolicy is deleted (the pods it selected are counted); a webhook is removed from a ValidatingWebhookConfiguration or MutatingWebhookConfiguration; a ValidatingAdmissionPolicy or its binding is deleted; a namespace's pod-security.kubernetes.io/enforce label is removed or relaxed (restricted to baseline or privileged, baseline to privileged). Critical: one of those webhook configurations is deleted, or a webhook's failurePolicy changes from Fail (the default when the field is absent) to Ignore. Editing a NetworkPolicy, rotating a webhook caBundle, adding a webhook, tightening pod-security, and audit or warn labels do not fire."},
	{"KB136", "reclaim-delete", High, "Data loses its protection: a PersistentVolume's reclaim policy changes to Delete, or a StatefulSet's persistentVolumeClaimRetentionPolicy (whenDeleted, whenScaled) does. Critical when the volume is Released or Failed: its claim is gone, so it is reclaimed at once. A volume that names no provisioner may have nobody who deletes its disk; the finding says \"may\". Creating an object with Delete does not fire."},
	{"KB137", "route-removed", High, "An Ingress, or a Gateway API Gateway or route, is deleted: requests for its hosts (named) no longer reach a Service through it."},
	{"KB138", "in-use-deleted", High, "A ConfigMap, Secret or ServiceAccount is deleted that unfinished pods of its namespace refer to (counted). New pods that need the ConfigMap or Secret do not start; the tokens of a deleted service account are refused at once. Warn when it is only an imagePullSecret. A reference marked optional does not count. Info when the pods could not be listed in full and none was found."},
	{"KB139", "suspended", High, "A Job with active pods is suspended: they are stopped. Warn when a CronJob, or a Job with no active pods, is suspended: nothing new starts until it is resumed."},
	{"KB140", "daemonset-placement", High, "A DaemonSet's nodeSelector gains or changes a label, or its required node affinity changes: its pods stop on nodes that do not match. Quiet when every node the selector picked has the new label, when the affinity only widens, when a label is removed from the selector, or when it runs nowhere."},
	{"KB141", "privileged-pod", High, "A Pod, or the pod template of a workload, reaches past its container: privileged, hostPID, hostNetwork or hostIPC, a hostPath volume, or a dangerous added capability (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, ALL …). On an update it fires when such a template changes."},
	{"KB142", "pod-reads-secret", Warn, "A container of a Pod or of a workload's pod template can read a Secret, or a key of one, that it could not read before (env, envFrom, a secret or projected volume it mounts): on create, or when an update adds the reference or the container. What the container prints of it can be read in the pod's log, which is a read and does not ask by default. Names and keys are shown, never values. An imagePullSecret does not fire."},
	{"KB143", "service-account-power", High, "The pods of a new Pod or workload, or of one whose service account changes, run as a service account that holds dangerous permissions (cluster-admin, admin, edit, or a role KB131 calls dangerous), bound by name or through a group, in any namespace: code in those pods can use them without passing through kube-belay. Info when kube-belay could not read the bindings or a role. Pods that get no token (automountServiceAccountToken false on the pod or its account) do not fire."},
	{"KB144", "crd-version-removed", High, "A CustomResourceDefinition stops serving a version it served (removed, or served set to false): clients and controllers that use it get 404."},
	{"KB145", "access-removed", Warn, "A Role, ClusterRole or a binding of one is deleted, or a binding loses subjects: who loses access is named."},
	{"KB133", "secret-change", Warn, "A Secret is created, changed or deleted; keys are named, values are never shown."},
	{"KB134", "node-change", High, "A node is deleted, cordoned (spec.unschedulable set) or gains a NoExecute taint. A NoSchedule taint added on its own is a warning. Pods on a deleted node are not counted, because a pod is not owned by its node; controllers evict them afterwards. Uncordoning, removing a taint, a PreferNoSchedule taint, a label and a status update do not fire."},
	{"KB135", "secret-erase", High, "A write to a Secret empties, shortens or removes a stored value, or empties or removes an annotation (lengths named, values never shown). The values in a Secret list kube-belay passed to the agent were emptied, so writing such a Secret back erases the real ones."},
	{"KB154", "helm-record", High, "A Helm release record (a Secret of type helm.sh/release.v1) is written with content its stored revision does not have, or one kube-belay cannot read: the record tells Helm, the person's own Helm included, which objects the release manages (upgrade deletes the ones the new chart lacks, rollback re-applies them, uninstall deletes them) and which hooks to run. The finding lists the objects (kind, namespace, name) and hooks (event, kind, name). A new revision is compared with the stored revision before it: the same objects and identical hooks are info, objects no longer listed a warning; an added object, an added or changed hook, a pod spec that newly reaches its node or a changed RBAC object is high. A rewrite that changes only the status (pending to deployed, superseded, uninstalling) has none."},
	{"KB155", "unknown-kind-delete", High, "A custom resource (any API group Kubernetes does not serve itself) is deleted: kube-belay does not know what its controller does then, and it may delete things outside the cluster."},
	{"KB151", "server-rejected", Info, "The API server refuses the write in a dry run; the real write would fail the same way, so nothing is sent."},
	{"KB152", "consequence-unknown", Critical, "kube-belay could not simulate the write (a webhook without dry-run support, a timeout, a server error, an aggregated API whose dry run is not trusted). Critical when the write could have a critical consequence (any delete, RBAC), high otherwise; the rules it could not check count as found for the policy."},
	{"KB153", "server-warning", Warn, "The API server returned a warning on the dry run (Pod Security, deprecated API, a policy in warn mode)."},
}

// Planned is empty. KB118, KB132 and KB134 shipped, narrower than the
// design note: what they still do not cover is in docs/rules.md.
var Planned []RuleInfo

// Lookup returns a rule by id.
func Lookup(id string) (RuleInfo, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleInfo{}, false
}

// Config tunes the rules.
type Config struct {
	Disable    []string
	Thresholds map[string]int // KB106: objects; KB114: percent
}

func (c Config) disabled(id string) bool {
	for _, d := range c.Disable {
		if d == id {
			return true
		}
	}
	return false
}

func (c Config) threshold(id string, def int) int {
	if v, ok := c.Thresholds[id]; ok && v > 0 {
		return v
	}
	return def
}

// Input is everything the rules look at.
type Input struct {
	Req     *classify.Request
	Sim     *simulate.Simulation
	Blast   *blast.Blast   // deletes only
	Service *blast.Service // Service updates only: pods behind it before and after
	// BoundRole is the Role or ClusterRole a binding refers to, read from
	// the cluster (nil when it does not exist or could not be read).
	BoundRole map[string]any
	// BoundRoleErr is set when the bound role could not be read.
	BoundRoleErr error
	// Scale is what a StatefulSet scale-down stops and deletes (nil for
	// every other write).
	Scale *blast.ScaleDown
	// Autoscalers are the HorizontalPodAutoscalers that target the workload
	// whose replicas the write changes.
	Autoscalers []blast.Autoscaler
	// AutoscalersUnknown is set when the autoscalers were looked for and
	// could not be listed in full (an error, more than one page).
	AutoscalersUnknown bool
	// Account is what RBAC lets the service account do that the pods of a
	// created or changed workload newly run as.
	Account *blast.AccountPower
	// Selected is the pods a selector was counted against: a NetworkPolicy
	// being written or deleted, or a PodDisruptionBudget being deleted.
	Selected *blast.Selected
	// Uses is which pods need the ConfigMaps, Secrets or service accounts
	// a delete removes.
	Uses *blast.Uses
	// NodesLeft is the nodes a DaemonSet's changed nodeSelector gives up.
	NodesLeft *blast.NodesLeft
	// HelmPrev is the stored release record of the revision before the one
	// a record create writes (nil when there is none or it is not a
	// genuine record of that release).
	HelmPrev map[string]any
}

type checker struct {
	in  *Input
	cfg Config
	out []Finding
}

func (c *checker) add(id, format string, args ...any) {
	r, _ := Lookup(id)
	c.addSev(id, r.Severity, nil, format, args...)
}

// addSev adds a finding with its own severity (and the rules it stands
// for, for KB109 and KB152).
func (c *checker) addSev(id string, sev Severity, possible []string, format string, args ...any) {
	if c.cfg.disabled(id) && id != "KB152" && id != "KB109" {
		return
	}
	r, _ := Lookup(id)
	// Every message is made visible as a whole: names, keys and paths in
	// it come from the cluster or the agent (H2 of the round-1 review).
	c.out = append(c.out, Finding{ID: id, Rule: r.Name, Severity: sev, Message: textsafe.Visible(fmt.Sprintf(format, args...)), Possible: possible})
}

// worst is the highest catalogue severity among ids, at least min.
func worst(ids []string, min Severity) Severity {
	s := min
	for _, id := range ids {
		if r, ok := Lookup(id); ok && r.Severity.Rank() > s.Rank() {
			s = r.Severity
		}
	}
	return s
}

// podKinds are the resources that carry a pod spec (PodSpecOf).
var podKinds = map[string]bool{
	"pods": true, "replicationcontrollers": true, "podtemplates": true,
	"apps/deployments": true, "apps/replicasets": true, "apps/statefulsets": true, "apps/daemonsets": true,
	"batch/jobs": true, "batch/cronjobs": true,
}

// changeRules are the rules that need an object that was there before.
var changeRules = map[string]string{
	"persistentvolumes": "KB136", "apps/statefulsets": "KB136", "batch/jobs": "KB139", "batch/cronjobs": "KB139",
	"apps/daemonsets": "KB140", "apiextensions.k8s.io/customresourcedefinitions": "KB144",
	"rbac.authorization.k8s.io/rolebindings": "KB145", "rbac.authorization.k8s.io/clusterrolebindings": "KB145",
}

// gatewayKinds are the Gateway API resources traffic comes in through.
var gatewayKinds = map[string]bool{
	"gateway.networking.k8s.io/gateways": true, "gateway.networking.k8s.io/httproutes": true, "gateway.networking.k8s.io/grpcroutes": true,
	"gateway.networking.k8s.io/tcproutes": true, "gateway.networking.k8s.io/tlsroutes": true, "gateway.networking.k8s.io/udproutes": true,
}

// PossibleFor is every rule that could fire for a write of this kind. When
// kube-belay cannot simulate a write, these are the consequences it cannot
// rule out. Rules that only exist once a dry run has answered are left out
// on purpose; TestPossibleForNamesWhatItLeavesOut names each one.
func PossibleFor(r *classify.Request) []string {
	var ids []string
	gr := r.GroupResource()
	verb := r.Verb
	if r.IsEviction() {
		verb = "delete" // an eviction deletes the pod
	}
	switch verb {
	case "delete", "deletecollection":
		if r.Resource == "namespaces" && r.Group == "" {
			ids = append(ids, "KB101")
		}
		if gr == "apiextensions.k8s.io/customresourcedefinitions" {
			ids = append(ids, "KB103")
		}
		// Any delete can cascade, through owner references, to a claim.
		ids = append(ids, "KB102", "KB104", "KB105", "KB106")
		if !builtinGroups[r.Group] {
			ids = append(ids, "KB155")
		}
		switch gr {
		case "storage.k8s.io/storageclasses":
			ids = append(ids, "KB130")
		case "policy/poddisruptionbudgets":
			ids = append(ids, "KB127")
		case "networking.k8s.io/networkpolicies",
			"admissionregistration.k8s.io/validatingwebhookconfigurations",
			"admissionregistration.k8s.io/mutatingwebhookconfigurations",
			"admissionregistration.k8s.io/validatingadmissionpolicies",
			"admissionregistration.k8s.io/validatingadmissionpolicybindings":
			ids = append(ids, "KB132")
		case "networking.k8s.io/ingresses":
			ids = append(ids, "KB137")
		case "configmaps", "secrets", "serviceaccounts":
			ids = append(ids, "KB138")
		}
		if gatewayKinds[gr] {
			ids = append(ids, "KB137")
		}
		if r.Group == "rbac.authorization.k8s.io" {
			ids = append(ids, "KB145")
		}
	default:
		if r.Group == "rbac.authorization.k8s.io" {
			ids = append(ids, "KB131")
		}
		switch gr {
		case "services":
			ids = append(ids, "KB113", "KB119")
		case "networking.k8s.io/ingresses", "endpoints", "discovery.k8s.io/endpointslices":
			ids = append(ids, "KB119")
		case "autoscaling/horizontalpodautoscalers":
			ids = append(ids, "KB120")
		case "policy/poddisruptionbudgets":
			ids = append(ids, "KB117")
		}
		if r.Group == "gateway.networking.k8s.io" {
			ids = append(ids, "KB119")
		}
		if workloads[r.Resource] || r.Subresource == "scale" {
			ids = append(ids, "KB114", "KB115", "KB116", "KB124", "KB125")
		}
		if workloads[r.Resource] && r.Resource != "daemonsets" || r.Subresource == "scale" {
			// An autoscaler may set this replica count again.
			ids = append(ids, "KB128")
		}
		if r.Subresource == "" && (workloads[r.Resource] || r.Resource == "pods" || r.Resource == "jobs" || r.Resource == "cronjobs") {
			// The body can remove a container, float an image tag, or reach the node.
			ids = append(ids, "KB118", "KB123", "KB141")
		}
		if r.Subresource == "" && (r.Resource == "replicationcontrollers" || r.Resource == "podtemplates") {
			// PodSpecOf reads these. images() does not, so a floating tag is not one of them.
			ids = append(ids, "KB141")
		}
		if r.Subresource == "" && podKinds[gr] {
			ids = append(ids, "KB142", "KB143")
		}
		switch gr {
		case "apps/statefulsets":
			// A scale-down with whenScaled Delete destroys claims.
			ids = append(ids, "KB102", "KB122")
		case "persistentvolumeclaims", "persistentvolumes":
			// Removing the last finalizer of one that is being deleted.
			ids = append(ids, "KB102", "KB126")
		case "networking.k8s.io/networkpolicies":
			ids = append(ids, "KB129")
		case "storage.k8s.io/storageclasses":
			ids = append(ids, "KB130")
		case "admissionregistration.k8s.io/validatingwebhookconfigurations",
			"admissionregistration.k8s.io/mutatingwebhookconfigurations",
			"namespaces":
			ids = append(ids, "KB132")
		}
		if id := changeRules[gr]; id != "" && r.Subresource == "" && r.Verb != "create" {
			ids = append(ids, id)
		}
	}
	if gr == "nodes" && r.Subresource != "status" {
		ids = append(ids, "KB134")
	}
	if gr == "configmaps" && clusterConfigMaps[r.Namespace+"/"+r.Name] != "" {
		ids = append(ids, "KB121")
	}
	if gr == "secrets" {
		ids = append(ids, "KB133")
		if r.Verb == "update" || r.Verb == "patch" {
			ids = append(ids, "KB135")
		}
		if r.Verb != "delete" && r.Verb != "deletecollection" {
			ids = append(ids, "KB154")
		}
	}
	return ids
}

// Evaluate runs every rule. Findings come back most severe first.
func Evaluate(in *Input, cfg Config) []Finding {
	c := &checker{in: in, cfg: cfg}
	sim := in.Sim
	if sim == nil {
		return nil
	}
	c.namespaceFinalize()
	switch {
	case sim.Err != nil:
		possible := PossibleFor(in.Req)
		what := ""
		if sim.Untrusted {
			c.addSev("KB152", Critical, possible, "kube-belay could not preview this change: %s; nothing is known about what it does", safeText(sim.Err.Error(), 200))
			break
		}
		if worst(possible, High) == Critical {
			what = "; treated as critical, because a write like this can be (" + strings.Join(possible, ", ") + ")"
		}
		c.addSev("KB152", worst(possible, High), possible, "kube-belay could not preview this change: %s%s", safeText(sim.Err.Error(), 200), what)
		if sim.After != nil && in.Req.Verb != "delete" && in.Req.Verb != "deletecollection" {
			// The dry run answered even though the read before it failed:
			// judge what the API server would store.
			c.rbac()
		}
	case sim.Rejected != nil:
		c.rejected()
	default:
		for _, w := range sim.Warnings {
			c.add("KB153", "the API server warns: %s", safeText(textsafe.Defuse(w), 200))
		}
		if in.Req.Verb == "delete" || in.Req.Verb == "deletecollection" || in.Req.IsEviction() {
			// An eviction deletes the pod: the blast of that delete.
			c.deletes()
			c.deleteKinds()
		} else {
			c.updates()
		}
		c.rbac()
		c.secret()
		c.helmRecord()
		c.clusterConfig()
	}
	sort.SliceStable(c.out, func(i, j int) bool { return c.out[i].Severity.Rank() > c.out[j].Severity.Rank() })
	return c.out
}

// MaxSeverity of a list ("" when empty).
func MaxSeverity(fs []Finding) Severity {
	var m Severity
	for _, f := range fs {
		if f.Severity.Rank() > m.Rank() {
			m = f.Severity
		}
	}
	return m
}

// ---- deletes ----------------------------------------------------------------

func (c *checker) deletes() {
	b := c.in.Blast
	r := c.in.Req
	if b == nil {
		return
	}
	atLeast := ""
	if b.Truncated {
		atLeast = "at least "
	}
	if r.Resource == "namespaces" && r.Group == "" && r.Subresource == "" {
		c.add("KB101", "deletes namespace %s and everything in it: %s%d objects (%s)", safeText(r.Name, 63), atLeast, b.Total-1, b.KindSummaryWithout("Namespace", 6))
	}
	for _, p := range b.PVCs {
		how := ""
		if p.Terminating {
			how = pendingWhy
		}
		c.claimData(p, how)
	}
	if b.CRDKind != "" && b.CRDCount > 0 {
		c.add("KB103", "deletes CustomResourceDefinition %s and with it all %s%d %s objects in every namespace", safeText(r.Name, 100), atLeast, b.CRDCount, b.CRDKind)
	}
	if b.Pods > 0 {
		running := ""
		if b.Running > 0 {
			running = fmt.Sprintf(" (%d running now)", b.Running)
		}
		c.add("KB104", "stops %s%d pod(s)%s", atLeast, b.Pods, running)
	}
	for _, s := range b.Services {
		if b.Target.Kind == "Service" && s.Name == b.Target.Name {
			c.add("KB105", "deletes Service %s, which sends traffic to %d pod(s): clients of %s lose their connection", s.Name, s.Before, s.Name)
		} else {
			c.add("KB105", "Service %s/%s loses all %d pod(s) behind it: traffic to it stops", s.Namespace, s.Name, s.Before)
		}
	}
	if limit := c.cfg.threshold("KB106", 10); b.Total > limit {
		c.add("KB106", "deletes %s%d objects in total (more than %d)", atLeast, b.Total, limit)
	}
	if len(b.Orphans) > 0 {
		c.add("KB107", "leaves %d object(s) running without an owner (propagationPolicy Orphan): %s", len(b.Orphans), refList(b.Orphans, 5))
	}
	if len(b.Finalizers) > 0 {
		c.add("KB108", "has finalizers %s: it stays Terminating until they finish", safeText(strings.Join(b.Finalizers, ", "), 200))
	}
	if b.Incomplete {
		possible := []string{"KB104", "KB105", "KB106"}
		if !b.ClaimsKnown {
			possible = append([]string{"KB102"}, possible...)
		}
		why := "the time budget ran out"
		if len(b.Notes) > 0 && !b.Truncated {
			why = safeText(b.Notes[0], 160)
		}
		data := "data loss was ruled out (every claim it could reach was read)"
		if !b.ClaimsKnown {
			data = "it may also destroy data on a PersistentVolumeClaim"
		}
		c.addSev("KB109", worst(possible, High), possible, "kube-belay could not see everything this delete takes with it (%s): the numbers are a minimum, and %s", why, data)
	}
}

func refList(refs []blast.Ref, n int) string {
	var parts []string
	for i, r := range refs {
		if i == n {
			parts = append(parts, fmt.Sprintf("and %d more", len(refs)-n))
			break
		}
		parts = append(parts, r.String())
	}
	return strings.Join(parts, ", ")
}

// ---- rejected dry runs (immutable fields) -------------------------------------

var workloads = map[string]bool{"deployments": true, "replicasets": true, "statefulsets": true, "daemonsets": true}

func (c *checker) rejected() {
	rej := c.in.Sim.Rejected
	r := c.in.Req
	// The server's message can repeat text of the request (an object name
	// the agent wrote): it is quoted as the server's words, and a
	// "kube-belay" in it is defused (review of the hook, F6).
	c.add("KB151", "the API server refuses this change in a dry run (HTTP %d); the API server's words: \"%s\"", rej.Code, safeText(textsafe.Defuse(rej.Message), 300))
	if rej.Status == nil || rej.Status.Details == nil {
		return
	}
	for _, cause := range rej.Status.Details.Causes {
		m := strings.ToLower(cause.Message)
		if strings.Contains(m, "updates to statefulset spec for fields other than") {
			c.add("KB112", "only replicas, template, updateStrategy and a few other fields of %s can be changed (volumeClaimTemplates, serviceName and selector cannot)", r.Target())
			continue
		}
		if !strings.Contains(m, "immutable") {
			continue
		}
		if cause.Field == "spec.selector" && workloads[r.Resource] {
			c.add("KB111", "spec.selector of %s cannot be changed. Deleting and recreating %s to get around this stops all its pods; that needs a person's decision", r.Target(), r.Name)
			continue
		}
		c.add("KB112", "%s cannot be changed on %s (immutable field)", safeText(cause.Field, 100), r.Target())
	}
}

// ---- updates (create, update, patch) -----------------------------------------

func (c *checker) updates() {
	before, after := c.in.Sim.Before, c.in.Sim.After
	if after == nil {
		return
	}
	kind := kobj.Kind(after)
	if c.in.Req.Subresource == "" {
		c.privileged(before, after)
		c.podSecrets(before, after)
		c.podAccount(before, after)
		c.finalizers(before, after)
		c.images(before, after)
		c.resources(before, after)
		c.rolloutAllAtOnce(before, after)
		c.removedContainers(before, after)
		c.guardrailWrite(before, after)
		c.nodeChanged(before, after)
		c.reclaimPolicy(before, after)
		c.suspended(before, after)
		c.daemonSetNodes(before, after)
		c.crdVersions(before, after)
		c.subjectsRemoved(before, after)
	}
	if c.in.Req.Subresource == "scale" {
		c.scale(before, after, kobj.Str(before, "kind"))
		c.stsScale()
		c.autoscaled(before, after)
		return
	}
	if c.in.Req.Subresource == "" {
		switch kind {
		case "Service", "Ingress":
			c.exposure(before, after, kind)
		case "EndpointSlice", "Endpoints":
			c.endpoints(before, after, kind)
		case "Gateway", "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute":
			c.gateway(before, after, kind)
		case "PodDisruptionBudget":
			c.pdb(before, after)
		case "HorizontalPodAutoscaler":
			c.hpa(before, after)
		case "NetworkPolicy":
			c.networkPolicy(before, after)
		case "StorageClass":
			c.storageClass(before, after)
		}
	}
	if before == nil {
		return // a new object: no rollout or traffic change
	}
	switch kind {
	case "Service":
		c.service(before, after)
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		c.scale(before, after, kind)
		c.stsScale()
		c.autoscaled(before, after)
		c.rollout(before, after, kind)
	}
}

func (c *checker) scale(before, after map[string]any, kind string) {
	oldR, ok1 := kobj.Int(before, "spec", "replicas")
	newR, ok2 := kobj.Int(after, "spec", "replicas")
	if !ok1 || !ok2 || newR >= oldR {
		return
	}
	what := c.in.Req.Target()
	if kind == "Scale" || kind == "" {
		what = classify.Singular(c.in.Req.Resource) + "/" + c.in.Req.Name
	}
	if newR == 0 {
		c.add("KB114", "scales %s from %d to 0 replicas: all its pods stop", what, oldR)
		return
	}
	pct := c.cfg.threshold("KB114", 50)
	if oldR > 0 && (oldR-newR)*100/oldR >= int64(pct) {
		c.add("KB114", "scales %s from %d to %d replicas (-%d%%)", what, oldR, newR, (oldR-newR)*100/oldR)
	}
}

func (c *checker) rollout(before, after map[string]any, kind string) {
	if kind == "Deployment" && before != nil && kobj.Get(before, "spec", "paused") == true && kobj.Get(after, "spec", "paused") != true {
		// kubectl rollout resume: the prompt shows only spec.paused going
		// away (found while reviewing a quiet mode that was not shipped). kube-belay does not compare
		// the template with the current ReplicaSet's; it says what resuming
		// can do.
		c.add("KB116", "resuming %s/%s: the Deployment rolls out whatever was changed in its pod template while it was paused", strings.ToLower(kind), safeText(kobj.Name(after), 120))
	}
	if !changed(before, after, "spec", "template") {
		return
	}
	replicas, ok := kobj.Int(after, "spec", "replicas")
	n := ""
	if ok {
		n = fmt.Sprintf(" of %d pod(s)", replicas)
	}
	imgs := imageChanges(before, after)
	img := ""
	if len(imgs) > 0 {
		img = "; image " + strings.Join(imgs, "; ")
	}
	if kind == "Deployment" && kobj.Str(after, "spec", "strategy", "type") == "Recreate" {
		c.add("KB115", "the pod template changes and the strategy is Recreate: all%s stop before new ones start (downtime)%s", strings.Replace(n, " of", "", 1), img)
		return
	}
	if len(imgs) == 0 && onlyRestartAnnotation(before, after) {
		c.add("KB116", "kubectl rollout restart: a rolling restart%s, nothing else changes", n)
		return
	}
	c.add("KB116", "the pod template changes: rolling restart%s%s", n, img)
}

// onlyRestartAnnotation reports whether the only change to the pod
// template is kubectl's restartedAt annotation.
func onlyRestartAnnotation(before, after map[string]any) bool {
	var ch []Change
	walk(kobj.Get(after, "spec", "template"), kobj.Get(before, "spec", "template"), "", &ch)
	for _, c := range ch {
		if !strings.Contains(c.Path, "kubectl.kubernetes.io/restartedAt") && c.Path != "metadata.annotations" {
			return false
		}
	}
	return len(ch) > 0
}

func (c *checker) service(before, after map[string]any) {
	var parts []string
	if changed(before, after, "spec", "selector") {
		parts = append(parts, fmt.Sprintf("selector %s → %s", selector(before), selector(after)))
	}
	parts = append(parts, servicePortChanges(before, after)...)
	if len(parts) == 0 {
		return
	}
	pods := ""
	if s := c.in.Service; s != nil && changed(before, after, "spec", "selector") {
		pods = fmt.Sprintf("; pods behind it: %d → %d", s.Before, s.After)
		if s.After == 0 && s.Before > 0 {
			pods += ", so traffic to it stops"
		}
	}
	c.add("KB113", "Service %s changes: %s%s", kobj.Name(after), strings.Join(parts, ", "), pods)
}

func selector(o map[string]any) string {
	m := kobj.StringMap(o, "spec", "selector")
	if len(m) == 0 {
		return "(none)"
	}
	var parts []string
	for k, v := range m {
		parts = append(parts, safeText(k+"="+v, 80))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// ---- exposure, disruption budgets, autoscalers, cluster config ------------------

func serviceType(o map[string]any) string {
	if t := kobj.Str(o, "spec", "type"); t != "" {
		return t
	}
	return "ClusterIP"
}

// exposure is KB119: Services and Ingresses that reach outside the
// cluster's usual paths (R3-H2 of the round-3 review: under [r] a
// LoadBalancer Service with externalIPs 10.96.0.10 and 8.8.8.8 passed).
func (c *checker) exposure(before, after map[string]any, kind string) {
	name := safeText(kobj.Name(after), 120)
	verb := "creates"
	if before != nil {
		verb = "changes"
	}
	var parts []string
	switch kind {
	case "Service":
		t := serviceType(after)
		switch {
		case before == nil && t != "ClusterIP":
			parts = append(parts, "type "+safeText(t, 30))
		case before != nil && serviceType(before) != t:
			parts = append(parts, "type "+safeText(serviceType(before), 30)+" → "+safeText(t, 30))
		}
		if t == "LoadBalancer" && len(parts) > 0 {
			parts[len(parts)-1] += " (a cloud load balancer, often reachable from the internet)"
		}
		if t == "NodePort" && len(parts) > 0 {
			parts[len(parts)-1] += " (open on a port of every node)"
		}
		if ips := stringsOf(kobj.Slice(after, "spec", "externalIPs")); len(ips) > 0 && (before == nil || changed(before, after, "spec", "externalIPs")) {
			parts = append(parts, "externalIPs "+safeText(strings.Join(ips, ", "), 160)+" (every pod's traffic to these addresses goes to this Service)")
		}
		if before != nil && changed(before, after, "spec", "loadBalancerSourceRanges") {
			parts = append(parts, "loadBalancerSourceRanges change")
		}
		if t == "ExternalName" && (before == nil || changed(before, after, "spec", "externalName")) {
			parts = append(parts, "points the name at "+safeText(kobj.Str(after, "spec", "externalName"), 120))
		}
		if before == nil {
			if why := ReservedService(kobj.Namespace(after), kobj.Name(after)); why != "" {
				parts = append(parts, why)
			}
		}
	case "Ingress":
		var hosts, backends []string
		for _, r := range kobj.Slice(after, "spec", "rules") {
			h := kobj.Str(r, "host")
			if h == "" {
				h = "*"
			}
			hosts = append(hosts, h)
			for _, p := range kobj.Slice(r, "http", "paths") {
				if svc := kobj.Str(p, "backend", "service", "name"); svc != "" {
					backends = append(backends, svc)
				}
			}
		}
		if svc := kobj.Str(after, "spec", "defaultBackend", "service", "name"); svc != "" {
			backends = append(backends, svc+" (default)")
		}
		if before != nil && !changed(before, after, "spec", "rules") && !changed(before, after, "spec", "tls") && !changed(before, after, "spec", "defaultBackend") &&
			!changed(before, after, "spec", "ingressClassName") {
			return
		}
		tls := "no TLS"
		if n := len(kobj.Slice(after, "spec", "tls")); n > 0 {
			tls = fmt.Sprintf("TLS for %d entr(ies)", n)
		}
		parts = append(parts, fmt.Sprintf("traffic from outside the cluster for hosts %s reaches Service(s) %s, %s", safeText(orNone(strings.Join(hosts, ", ")), 200), safeText(orNone(strings.Join(backends, ", ")), 200), tls))
	}
	if len(parts) == 0 {
		return
	}
	c.add("KB119", "%s %s %s: %s", verb, kind, name, strings.Join(parts, "; "))
}

// pdb is KB117: a budget that blocks every drain.
func (c *checker) pdb(before, after map[string]any) {
	if before != nil && !changed(before, after, "spec") {
		return
	}
	var parts []string
	maxU, minA := kobj.Get(after, "spec", "maxUnavailable"), kobj.Get(after, "spec", "minAvailable")
	// The API server takes "00%" and "0100%" too (R4-L3 of the round-4
	// review): the number is parsed, not the spelling compared.
	maxN, _, maxOK := intOrPercent(maxU)
	minN, minPct, minOK := intOrPercent(minA)
	if maxOK && maxN == 0 || minOK && minPct && minN >= 100 {
		parts = append(parts, "allows no voluntary disruption, so node drains and cluster upgrades stop at its pods")
	}
	sel := kobj.Map(after, "spec", "selector")
	if len(kobj.Map(sel, "matchLabels")) == 0 && len(kobj.Slice(sel, "matchExpressions")) == 0 {
		parts = append(parts, "selects every pod in its namespace")
	}
	if len(parts) > 0 {
		c.add("KB117", "PodDisruptionBudget %s %s", safeText(kobj.Name(after), 120), strings.Join(parts, "; "))
	}
}

// hpa is KB120: an autoscaler sets replicas from now on, down too.
func (c *checker) hpa(before, after map[string]any) {
	target := func(o map[string]any) string {
		return strings.ToLower(kobj.Str(o, "spec", "scaleTargetRef", "kind")) + "/" + kobj.Str(o, "spec", "scaleTargetRef", "name")
	}
	limits := func(o map[string]any) (int64, int64) {
		lo, ok := kobj.Int(o, "spec", "minReplicas")
		if !ok {
			lo = 1
		}
		hi, _ := kobj.Int(o, "spec", "maxReplicas")
		return lo, hi
	}
	lo, hi := limits(after)
	zero := ""
	if lo == 0 {
		zero = " (it can scale it to zero)"
	}
	name := safeText(kobj.Name(after), 120)
	if before == nil {
		c.add("KB120", "creates HorizontalPodAutoscaler %s: from now on it sets the replicas of %s between %d and %d, and scales it down if it runs more%s", name, safeText(target(after), 160), lo, hi, zero)
		return
	}
	blo, bhi := limits(before)
	metrics := ""
	if changed(before, after, "spec", "metrics") {
		// A higher target value scales the workload down to minReplicas
		// (R4-L4 of the round-4 review: CPU 80 % → 1000 %).
		metrics = fmt.Sprintf("; what it scales on changes: %s → %s", safeText(hpaMetrics(before), 200), safeText(hpaMetrics(after), 200))
	}
	if target(before) != target(after) || lo < blo || hi < bhi || metrics != "" {
		c.add("KB120", "changes HorizontalPodAutoscaler %s: replicas of %s between %d and %d, before %d and %d of %s%s%s", name, safeText(target(after), 160), lo, hi, blo, bhi, safeText(target(before), 160), zero, metrics)
	}
}

// clusterConfigMaps are ConfigMaps the cluster itself reads.
var clusterConfigMaps = map[string]string{
	"kube-system/aws-auth":                           "on EKS it maps IAM roles and users to Kubernetes users and groups (system:masters is cluster-admin)",
	"kube-system/coredns":                            "the cluster's DNS: where every pod's name lookups go",
	"kube-system/kube-proxy":                         "how every node routes Service traffic",
	"kube-system/kubeadm-config":                     "what kubeadm uses for upgrades and new nodes",
	"kube-system/kubelet-config":                     "the kubelet configuration nodes read",
	"kube-system/extension-apiserver-authentication": "how aggregated API servers trust requests",
	"kube-public/cluster-info":                       "the CA and address new nodes and clients trust",
}

// clusterConfig is KB121 (critical for aws-auth).
func (c *checker) clusterConfig() {
	r := c.in.Req
	if r.GroupResource() != "configmaps" {
		return
	}
	if r.Verb == "deletecollection" {
		for _, it := range kobj.Slice(c.in.Sim.After, "items") {
			m, _ := it.(map[string]any)
			if n := kobj.Name(m); clusterConfigMaps[r.Namespace+"/"+n] != "" {
				c.addSev("KB121", Critical, nil, "deletes configmap/%s in %s, with the others: %s", n, r.Namespace, clusterConfigMaps[r.Namespace+"/"+n])
			}
		}
		return
	}
	name := r.Name
	if name == "" {
		name = kobj.Name(c.in.Sim.After)
	}
	what := clusterConfigMaps[r.Namespace+"/"+name]
	if what == "" {
		return
	}
	verb := "changes"
	switch {
	case r.Verb == "delete":
		verb = "deletes"
	case c.in.Sim.Before == nil:
		verb = "creates"
	}
	sev := High
	if name == "aws-auth" {
		sev = Critical
	}
	c.addSev("KB121", sev, nil, "%s configmap/%s in %s: %s", verb, name, r.Namespace, what)
}

// ---- privileged pods (KB141) ---------------------------------------------------

// dangerousCaps are added capabilities that reach the node.
var dangerousCaps = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "NET_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true, "SYS_RAWIO": true,
	"DAC_READ_SEARCH": true, "DAC_OVERRIDE": true, "BPF": true, "PERFMON": true, "SYS_BOOT": true, "SYS_TIME": true,
	"MKNOD": true, "NET_RAW": true, "SYS_CHROOT": true, "SETFCAP": true,
}

// PodSpecOf returns the pod spec of a Pod or of a workload's template (nil
// for other kinds).
func PodSpecOf(obj map[string]any) map[string]any {
	switch kobj.Kind(obj) {
	case "ReplicationController":
		return kobj.Map(obj, "spec", "template", "spec")
	case "PodTemplate":
		return kobj.Map(obj, "template", "spec")
	}
	if path := podSpecPath(kobj.Kind(obj)); path != nil {
		return kobj.Map(obj, path...)
	}
	return nil
}

// PodRisks lists what a pod spec does past its container, in words.
func PodRisks(spec map[string]any) []string {
	if spec == nil {
		return nil
	}
	var out []string
	for _, f := range []string{"hostPID", "hostNetwork", "hostIPC"} {
		if kobj.Get(spec, f) == true {
			out = append(out, f)
		}
	}
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		for _, ct := range kobj.Slice(spec, list) {
			name := safeText(kobj.Str(ct, "name"), 63)
			if kobj.Get(ct, "securityContext", "privileged") == true {
				out = append(out, "container "+name+" is privileged")
			}
			var caps []string
			for _, x := range kobj.Slice(ct, "securityContext", "capabilities", "add") {
				cp := strings.TrimPrefix(strings.ToUpper(fmt.Sprint(x)), "CAP_")
				if dangerousCaps[cp] {
					caps = append(caps, cp)
				}
			}
			if len(caps) > 0 {
				out = append(out, "container "+name+" adds "+strings.Join(caps, ","))
			}
		}
	}
	for _, v := range kobj.Slice(spec, "volumes") {
		if p := kobj.Str(v, "hostPath", "path"); p != "" {
			out = append(out, "hostPath "+safeText(p, 100))
		}
	}
	return out
}

// privileged is KB141: a Pod or pod template that reaches the node. On an
// update it fires when the template of such a spec changes (new code runs
// with the same access).
func (c *checker) privileged(before, after map[string]any) {
	risks := PodRisks(PodSpecOf(after))
	if len(risks) == 0 {
		return
	}
	if before != nil {
		bs, as := PodSpecOf(before), PodSpecOf(after)
		var ch []Change
		walk(as, bs, "", &ch)
		if len(ch) == 0 && strings.Join(PodRisks(bs), ";") == strings.Join(risks, ";") {
			return // the pod spec is not touched
		}
	}
	what := "creates"
	if before != nil {
		what = "changes"
	}
	its := "its pods reach"
	if kobj.Kind(after) == "Pod" {
		its = "it reaches"
	}
	where := ""
	if ns := kobj.Namespace(after); ns != "" {
		where = " in " + ns
	} else if c.in.Req.Namespace != "" {
		where = " in " + c.in.Req.Namespace
	}
	c.add("KB141", "%s %s %s%s: %s the node: %s", what, safeText(kobj.Kind(after), 40), safeText(kobj.Name(after), 120), safeText(where, 70), its, strings.Join(risks, "; "))
}

// ---- security --------------------------------------------------------------

// powerfulRoles are built-in ClusterRoles that are dangerous to hand out.
var powerfulRoles = map[string]string{
	"cluster-admin": "full control of everything",
	"admin":         "full control of a namespace, Secrets and RBAC included",
	"edit":          "changes to most objects, reading Secrets and running pods as any service account",
}

// broadGroups are subjects that mean "everyone" of some sort.
var broadGroups = map[string]string{
	"system:authenticated":   "every signed-in user and service account",
	"system:serviceaccounts": "every service account in the cluster",
	"system:unauthenticated": "anyone, without signing in",
}

var aggregationLabels = []string{
	"rbac.authorization.k8s.io/aggregate-to-admin",
	"rbac.authorization.k8s.io/aggregate-to-edit",
	"rbac.authorization.k8s.io/aggregate-to-view",
}

type danger struct {
	what string
	sev  Severity
}

// dangers judges the rules of a Role or ClusterRole against a small table
// of permissions that amount to more power than they say.
func dangers(role map[string]any) []danger {
	var out []danger
	for _, rule := range kobj.Slice(role, "rules") {
		verbs := stringsOf(kobj.Slice(rule, "verbs"))
		res := stringsOf(kobj.Slice(rule, "resources"))
		urls := stringsOf(kobj.Slice(rule, "nonResourceURLs"))
		verb := func(vs ...string) bool {
			for _, v := range vs {
				if contains(verbs, v) || contains(verbs, "*") {
					return true
				}
			}
			return false
		}
		on := func(rs ...string) bool {
			for _, r := range rs {
				if contains(res, r) || contains(res, "*") {
					return true
				}
			}
			return false
		}
		switch {
		case contains(verbs, "*") && contains(res, "*"):
			out = append(out, danger{"every verb on every resource", Critical})
			continue
		case contains(verbs, "*") && len(res) > 0:
			out = append(out, danger{"every verb on " + strings.Join(res, ","), High})
		}
		for _, v := range []string{"escalate", "bind", "impersonate"} {
			// Impersonating only an "extra" field (userextras/scopes…) does
			// nothing without a user, group, account or uid to go with it.
			if v == "impersonate" && len(res) > 0 && !on("users", "groups", "serviceaccounts", "uids") {
				continue
			}
			if contains(verbs, v) {
				out = append(out, danger{"verb " + v, Critical})
			}
		}
		// WebSocket exec is authorised with get on clusters before 1.31
		// (and where AuthorizePodWebsocketUpgradeCreatePermission is off).
		if verb("create", "get") && on("pods/exec", "pods/attach") {
			out = append(out, danger{"running commands in pods (pods/exec)", Critical})
		}
		if verb("update", "patch") && on("pods/ephemeralcontainers") {
			out = append(out, danger{"adding debug containers to pods (pods/ephemeralcontainers, as powerful as exec)", Critical})
		}
		if verb("create", "update", "patch") && on("pods", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs", "replicationcontrollers") && !contains(res, "*") {
			out = append(out, danger{"creating or changing pods and workloads (they run as any service account of the namespace, with its token)", High})
		}
		if verb("update", "patch") && on("nodes") && !contains(res, "*") {
			out = append(out, danger{"changing nodes (labels and taints steer where pods run)", High})
		}
		if verb("create") && on("serviceaccounts/token") {
			out = append(out, danger{"minting service account tokens", Critical})
		}
		if verb("get", "create") && on("nodes/proxy") {
			out = append(out, danger{"the kubelet API (nodes/proxy)", Critical})
		}
		if verb("update", "patch") && on("certificatesigningrequests/approval") {
			out = append(out, danger{"approving certificates", Critical})
		}
		if verb("create", "update", "patch", "delete") && on("mutatingwebhookconfigurations", "validatingwebhookconfigurations", "validatingadmissionpolicies", "validatingadmissionpolicybindings") {
			out = append(out, danger{"changing admission webhooks and policies", Critical})
		}
		if verb("get", "list", "watch") && on("secrets") && !contains(res, "*") {
			what := "reading Secrets"
			if names := stringsOf(kobj.Slice(rule, "resourceNames")); len(names) > 0 {
				for i := range names {
					names[i] = plainName(names[i])
				}
				what = "reading Secret " + nameList(names, 3)
			}
			out = append(out, danger{what, High})
		}
		if groups := stringsOf(kobj.Slice(rule, "apiGroups")); verb("get", "list", "watch") && contains(res, "*") && (contains(groups, "") || contains(groups, "*")) {
			out = append(out, danger{"reading every resource, Secrets included", High})
		}
		if contains(urls, "*") {
			out = append(out, danger{"every non-resource URL", High})
		}
	}
	return out
}

func dangerSummary(ds []danger) (string, Severity) {
	var parts []string
	var sev Severity
	seen := map[string]bool{}
	for _, d := range ds {
		if !seen[d.what] {
			seen[d.what] = true
			parts = append(parts, d.what)
		}
		if d.sev.Rank() > sev.Rank() {
			sev = d.sev
		}
	}
	return strings.Join(parts, "; "), sev
}

func (c *checker) rbac() {
	r := c.in.Req
	if r.Group != "rbac.authorization.k8s.io" || r.Verb == "delete" || r.Verb == "deletecollection" {
		return
	}
	obj, before := c.in.Sim.After, c.in.Sim.Before
	if obj == nil {
		return
	}
	switch r.Resource {
	case "rolebindings", "clusterrolebindings":
		if before != nil && !changed(before, obj, "roleRef") && !changed(before, obj, "subjects") {
			return // only metadata changed: it grants what it granted
		}
		role := kobj.Str(obj, "roleRef", "name")
		roleKind := kobj.Str(obj, "roleRef", "kind")
		var subj []string
		broad := ""
		for _, s := range kobj.Slice(obj, "subjects") {
			name := kobj.Str(s, "name")
			subj = append(subj, kobj.Str(s, "kind")+" "+name)
			if w, ok := broadGroups[name]; ok && kobj.Str(s, "kind") == "Group" {
				broad = w
			} else if kobj.Str(s, "kind") == "Group" && strings.HasPrefix(name, "system:serviceaccounts:") && broad == "" {
				broad = "every service account in namespace " + strings.TrimPrefix(name, "system:serviceaccounts:")
			}
		}
		where := "the whole cluster"
		if r.Resource == "rolebindings" {
			where = "namespace " + kobj.Namespace(obj)
		}
		why, sev := "", Severity("")
		if w, ok := powerfulRoles[role]; ok && roleKind == "ClusterRole" {
			why, sev = w, Critical
		} else if c.in.BoundRole != nil {
			why, sev = dangerSummary(dangers(c.in.BoundRole))
		} else if c.in.BoundRoleErr != nil {
			why, sev = "kube-belay could not read the role to judge it ("+c.in.BoundRoleErr.Error()+")", Critical
		}
		if broad != "" {
			if sev == "" {
				why, sev = "whatever the role allows", High
			} else {
				sev = Critical
			}
			why += "; the subjects include " + broad
		}
		if sev == "" {
			return
		}
		c.addSev("KB131", sev, nil, "grants %s %s %s (%s) in %s", safeText(orNone(strings.Join(subj, ", ")), 200), safeText(roleKind, 20), safeText(role, 100), safeText(why, 300), where)
	case "roles", "clusterroles":
		after := dangers(obj)
		if before != nil {
			// On an update only what is new counts.
			old := map[string]bool{}
			for _, d := range dangers(before) {
				old[d.what] = true
			}
			var fresh []danger
			for _, d := range after {
				if !old[d.what] {
					fresh = append(fresh, d)
				}
			}
			after = fresh
		}
		for _, l := range aggregationLabels {
			if kobj.Str(obj, "metadata", "labels", l) == "true" && (before == nil || kobj.Str(before, "metadata", "labels", l) != "true") {
				after = append(after, danger{"label " + l + ": its rules are added to everyone who holds " + strings.TrimPrefix(l, "rbac.authorization.k8s.io/aggregate-to-"), Critical})
			}
		}
		if len(after) == 0 {
			return
		}
		why, sev := dangerSummary(after)
		c.addSev("KB131", sev, nil, "%s %s grants %s", classify.Singular(r.Resource), safeText(kobj.Name(obj), 100), safeText(why, 300))
	}
}

func (c *checker) secret() {
	r := c.in.Req
	if r.GroupResource() != "secrets" {
		return
	}
	sim := c.in.Sim
	switch r.Verb {
	case "delete":
		c.add("KB133", "deletes Secret %s (keys: %s)", r.Name, keys(sim.Before))
	case "deletecollection":
		c.add("KB133", "deletes %d Secret(s) in %s", len(kobj.Slice(sim.After, "items")), r.Namespace)
	case "create":
		c.add("KB133", "creates Secret %s (keys: %s); values are not shown", kobj.Name(sim.After), keys(sim.After))
	default:
		var changedKeys []string
		for _, ch := range Diff(sim.Before, sim.After) {
			if strings.HasPrefix(ch.Path, "data") {
				changedKeys = append(changedKeys, strings.TrimPrefix(strings.TrimPrefix(ch.Path, "data"), "."))
			}
		}
		if len(changedKeys) > 0 || sim.Before == nil {
			c.add("KB133", "changes Secret %s (keys changed: %s); values are not shown", kobj.Name(sim.After), orNone(safeText(strings.Join(changedKeys, ", "), 200)))
		}
		if sim.Before != nil && sim.After != nil {
			if erased := secretErasures(sim.Before, sim.After); len(erased) > 0 {
				c.add("KB135", "this write %s of Secret %s (a Secret the agent got from a list has its values emptied by kube-belay: writing it back erases the real ones)", safeText(strings.Join(erased, "; "), 400), kobj.Name(sim.After))
			}
		}
	}
}

// secretErasures says, in words and lengths only, which stored values of a
// Secret a write empties, shortens or removes, and which annotation values
// it empties (R3-H1 of the round-3 review: `get -o yaml | replace` of a
// listed Secret wiped its password, and the box showed "(redacted) →
// (redacted)").
func secretErasures(before, after map[string]any) []string {
	var out []string
	bd, ad := kobj.Map(before, "data"), kobj.Map(after, "data")
	for _, k := range sortedKeys(bd) {
		bn := decodedLen(bd[k])
		if bn == 0 {
			continue
		}
		av, ok := ad[k]
		switch an := decodedLen(av); {
		case !ok:
			out = append(out, fmt.Sprintf("REMOVES data.%s (%d bytes)", k, bn))
		case an == 0:
			out = append(out, fmt.Sprintf("ERASES the value of data.%s (%d bytes → empty)", k, bn))
		case an < bn && kobj.Str(after, "type") != "helm.sh/release.v1":
			// Helm rewrites its release records all the time; a shorter
			// record is normal, an empty one is not.
			out = append(out, fmt.Sprintf("shortens data.%s from %d to %d bytes", k, bn, an))
		}
	}
	ba, aa := kobj.Map(before, "metadata", "annotations"), kobj.Map(after, "metadata", "annotations")
	for _, k := range sortedKeys(ba) {
		if v, _ := ba[k].(string); v == "" {
			continue
		}
		if v, ok := aa[k].(string); ok && v == "" {
			out = append(out, fmt.Sprintf("ERASES the value of annotation %s", k))
		} else if !ok {
			out = append(out, fmt.Sprintf("REMOVES annotation %s", k))
		}
	}
	return out
}

// decodedLen is the length of a Secret data value (base64 in JSON).
func decodedLen(v any) int {
	s, _ := v.(string)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return len(b)
	}
	return len(s)
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func keys(o map[string]any) string {
	var ks []string
	for k := range kobj.Map(o, "data") {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return orNone(safeText(strings.Join(ks, ", "), 200))
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func stringsOf(l []any) []string {
	var out []string
	for _, v := range l {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
