# Rules: belay.yaml and the consequence rules

Two kinds of rules: your policy (`belay.yaml`, which decides allow, ask or deny) and kube-belay's consequence rules
(KB101…, which explain what a write would do). A commented policy example is
[examples/belay.yaml](../examples/belay.yaml).

## Which rules are in force

Without `--policy`, `serve` uses `~/.config/kube-belay/belay.yaml` only when it weakens nothing; a file there that is
weaker than the built-in defaults makes `serve` stop at start, list what it weakens and ask you to name it with
`--policy` (an agent running as your user can write that file too). Else the built-in defaults. A `./belay.yaml` in
the current folder is **not** used unless you pass `--policy ./belay.yaml`: that folder is usually the agent's, and an
agent can write a policy there (serve says when it ignores one). The `rules` line names the file and its sha256, and
**every setting weaker than the built-in defaults** is printed as `WEAKER THAN THE BUILT-IN DEFAULTS: …`: class
defaults that ask or allow where the built-in asks or denies (impersonation and token requests too, and ask rules that
name those classes), switched-off consequence rules, raised thresholds, allow rules, a missing critical-findings rule.
While `serve` runs it reads the file every 3 seconds; a change is printed and logged, never loaded. `--policy builtin`
always uses the built-in defaults. A commented example is [examples/belay.yaml](../examples/belay.yaml); it lets
writes through on `kind-*` contexts.

## belay.yaml

kube-belay reads `--policy` (`builtin` for the built-in defaults), else `~/.config/kube-belay/belay.yaml` when it
weakens nothing (a weaker one must be named), else its built-in defaults (`kube-belay policy check --print-default`);
`./belay.yaml` only when `--policy` names it.
[examples/belay.yaml](../examples/belay.yaml) is a commented example.

- Every rule whose `match` (and `when`) fits applies, and **the strictest action wins**: `deny` > `ask` > `allow`.
  Order does not matter, so an `allow` for dev never switches off a `deny` for data loss. A rule that asks or allows
  lowers the built-in refusal of token requests and impersonation only when it names that class in `classes:`
  (`{match: {namespaces: [dev]}, action: ask}` leaves token requests in dev refused), and the banner lists every rule
  that does.
- `match` keys: `contexts`, `clusters` (server URL), `namespaces`, `resources` (`deployments`, `apps/deployments`,
  `pods/exec`), `verbs`, `classes`, `names`, `userAgents`. Keys are ANDed, list items ORed, `*` is a wildcard. For a
  deletecollection, `names` is matched against every object it would delete (a deny or ask rule when any matches, an
  allow rule only when all do).
- `when` tests the consequence of a simulated write: `severityAtLeast`, `findings: [KB102]`, `deletes: {moreThan: 50}`,
  `pods: {moreThan: 10}`. When kube-belay could not see the whole effect (KB109, KB152), the consequences it could not
  rule out count as found.
- When no rule matches, the class default applies: reads `allow`; Secret reads, writes, exec/port-forward/proxy and
  unknown requests `ask`; token requests (also a Secret of type `kubernetes.io/service-account-token`, which the
  token controller fills with a long-lived token, and in kube-system a Secret of type `bootstrap.kubernetes.io/token`
  or named `bootstrap-token-*`, a token the agent chooses and, with bootstrap-token authentication on, signs in with)
  and impersonation `deny`. Other Secret types (Opaque, tls, dockerconfigjson, basic-auth, ssh-auth) hold what the
  writer already knows and are ordinary writes.
- A rule's `message:` reaches the agent as the policy file's words, marked so ("The policy file's message (written by
  whoever wrote …, not by kube-belay)"), with "kube-belay" in it defused: an agent that can write the file must not
  speak as kube-belay to the next session. A file found in `~/.config` and not named with `--policy` is named in the
  banner as such even when it weakens nothing.
- Unknown keys are errors, so a typo never silently weakens a policy (``unknown key `namespace` in match (did you mean
  `namespaces`?)``). `kube-belay policy check` validates a file and warns about resource names that are not built-in
  (`deploymnets`: did you mean `deployments`?), namespaces that look like typos of `kube-system` and friends, and
  rules that can never match (`classes: [read]` with `verbs: [delete]`; Secrets with `classes: [read]`).
- The policy is read once at start, and its sha256 is printed and goes into the log. A change to the file while `serve`
  runs is printed and logged, never loaded. The agent cannot change it through kube-belay. `policy check` prints the
  sha256 and every setting weaker than the built-in defaults.

## What kube-belay explains today

| ID | Fires when | Severity |
|---|---|---|
| KB101 | a Namespace is deleted (its objects counted by kind) | critical |
| KB102 | a PVC or PV is deleted and the volume's reclaim policy is Delete: directly, with its owner or namespace, by a StatefulSet scale-down with `whenScaled: Delete`, by removing the last finalizer of a claim that is being deleted, or because the write stops the last pod such a claim was waiting for (`pvc-protection`); or its volume could not be read | critical |
| KB103 | a CRD with instances is deleted | critical |
| KB104 | a delete stops pods | high |
| KB105 | a delete leaves a Service with no pods, or deletes a Service that has pods | high |
| KB106 | a delete removes more than 10 objects | high |
| KB107 | `propagationPolicy: Orphan` leaves dependents without an owner | info |
| KB108 | the target has finalizers | info |
| KB109 | kube-belay could not see everything a delete takes with it | critical, or high when data loss is ruled out |
| KB111 | a workload selector change is refused (deleting and recreating it would stop its pods) | high |
| KB112 | an immutable field is changed, and the API server refuses it | high |
| KB113 | a Service's selector or ports change (pods behind it, before → after) | high |
| KB114 | replicas go to 0 or drop by 50 % or more, also through `/scale` | high |
| KB115 | the pod template changes with `strategy: Recreate` | high |
| KB116 | the pod template changes: rolling restart (image changes named; `kubectl rollout restart` named as such); a paused Deployment is resumed (it rolls out whatever was changed while it was paused) | info |
| KB117 | a PodDisruptionBudget allows no voluntary disruption (`0`, `"0%"`, `"100%"`, however spelled: `"00%"`, `"0100%"`) or selects every pod of its namespace (drains stop); an integer `minAvailable` equal to the replicas is not judged | high |
| KB118 | a container or an init container is removed from a Pod or a workload's pod template (the process stops on the next rollout; a CronJob's future jobs no longer run it). Warn when only a named container port is removed | high; warn for the port |
| KB119 | a Service of type LoadBalancer, NodePort or ExternalName, with externalIPs, or a change of these; a new Service named `kubernetes` (outside default) or `kube-dns` (outside kube-system); an Ingress created or its hosts, TLS or backends changed; an EndpointSlice labelled for a Service or an Endpoints written (where that Service's traffic goes); a Gateway API Gateway or route written | high (an EndpointSlice or Endpoints the controller wrote, with Pod references only: warn) |
| KB120 | an HPA is created, or its minimum or maximum goes down, or its target or its metrics (what it scales on and the target value) change | high |
| KB121 | `aws-auth`, `coredns`, `kube-proxy`, `kubeadm-config`, `kubelet-config` or `extension-apiserver-authentication` in kube-system, or `cluster-info` in kube-public, is created, changed or deleted | high (`aws-auth`: critical) |
| KB122 | a StatefulSet is scaled down, also through `/scale`: the pods that stop are named (the highest numbers), and the claims its controller deletes with `whenScaled: Delete` (KB102 says which data goes) | high; warn when the claims stay or there are none |
| KB123 | a container is created with, or changed to, an image with the tag `latest` or no tag (a digest is pinned) | warn |
| KB124 | a container's memory limit goes down (OOM kills above the new limit); a memory or cpu limit or request is removed, or a cpu limit goes down | high; warn for the removals and the cpu limit |
| KB125 | a Deployment, StatefulSet or DaemonSet has `maxUnavailable: 100%` (or a number that covers its replicas; for a Deployment, `maxSurge` and `maxUnavailable` resolved as its controller does, so replicas 1 with `maxSurge: 0` and `maxUnavailable: 25%` counts: the only pod stops first): on create, when the setting changes to it, and when the pod template changes with it in place | high |
| KB126 | a finalizer is removed, or a namespace's `/finalize` is written. Removing the last one from an object that is being deleted deletes it at once, and that delete is judged like any other (KB102, KB104 …) | high |
| KB127 | a PodDisruptionBudget is deleted (the pods it guards counted) | warn |
| KB128 | replicas are set by hand on a workload a HorizontalPodAutoscaler targets (it sets them again within seconds) | warn; info for a scale up inside its range, and when the autoscalers could not be listed in full |
| KB129 | a NetworkPolicy allows no incoming or no outgoing traffic for the pods it selects (counted; every pod of the namespace when its selector is empty) | high |
| KB130 | the default StorageClass is deleted or loses its default annotation | high |
| KB131 | a binding grants cluster-admin, admin, edit or a role with dangerous rules, or binds a broad group; a role gains `*`, escalate, bind, impersonate, pods/exec or attach (create or get), pods/ephemeralcontainers, token minting, nodes/proxy, CSR approval, webhook changes or an aggregation label | critical (reading Secrets, creating pods or workloads, changing nodes: high) |
| KB132 | a guardrail is removed or weakened: a NetworkPolicy deleted (pods it selected, counted); a webhook removed from a validating or mutating webhook configuration; a ValidatingAdmissionPolicy or its binding deleted; `pod-security.kubernetes.io/enforce` removed or relaxed. Critical when the webhook configuration itself is deleted, or a webhook's `failurePolicy` goes from Fail (the default) to Ignore | high; critical for a deleted webhook configuration and for Fail → Ignore |
| KB136 | a PersistentVolume's reclaim policy changes to `Delete`, or a StatefulSet's `persistentVolumeClaimRetentionPolicy` (`whenDeleted`, `whenScaled`) does | high; critical when the volume is Released or Failed (its claim is gone, so it is reclaimed at once) |
| KB137 | an Ingress, or a Gateway API Gateway or route, is deleted (the hosts it served are named) | high |
| KB138 | a ConfigMap, Secret or ServiceAccount is deleted that unfinished pods of the namespace refer to (counted; references marked `optional` are not) | high; warn when it is only an `imagePullSecret`; info when the pods could not be listed in full and none was found |
| KB139 | a Job with active pods is suspended (they stop); a CronJob, or a Job with no active pods, is suspended | high; warn for the last two |
| KB140 | a DaemonSet's `nodeSelector` gains or changes a label, or its required node affinity gets narrower: its pods stop on nodes that do not match (the nodes that lack the label are counted; none: no finding) | high |
| KB141 | a Pod or a workload's pod template is privileged, uses hostPID/hostNetwork/hostIPC or a hostPath volume, or adds a dangerous capability; on an update, when such a template changes | high |
| KB142 | a container of a Pod or a workload's pod template can read a Secret, or a key of one, that it could not read before (`env`, `envFrom`, a secret or projected volume it mounts), on create too: what it prints can be read in the pod's log, and a log is a read, which does not ask by default. Keys are named, values never shown | warn |
| KB143 | the pods of a created workload, or of one whose service account changes, run as an account that holds `cluster-admin`, `admin`, `edit` or a role KB131 calls dangerous: bound by name, as a user or through a group, in the whole cluster or any namespace | high; info when the bindings or a role could not be read |
| KB144 | a CustomResourceDefinition stops serving a version it served | high |
| KB145 | a Role, ClusterRole or a binding is deleted, or a binding loses subjects (named) | warn |
| KB133 | a Secret is created, changed or deleted (keys named, values never shown) | warn |
| KB134 | a node is deleted, cordoned, or gains a NoExecute taint. A NoSchedule taint on its own is a warning. Pods on a deleted node are not counted: a pod is not owned by its node | high; warn for NoSchedule alone |
| KB135 | a write empties, shortens or removes a stored Secret value, or empties or removes an annotation (lengths named) | high |
| KB151 | the API server refuses the write in the dry run; nothing is sent | info |
| KB152 | the write could not be simulated (a webhook without dry-run support, a timeout, an aggregated API) | critical when the write could be (any delete, RBAC), else high |
| KB153 | the API server warned on the dry run | warn |
| KB154 | a Helm release record is written with content its stored revision does not have, or cannot be read, or its name, labels and content disagree; lists the objects and hooks it tells Helm to manage and run. A new revision is compared with the stored one before it. A status-only rewrite has none | high: a first install, an added object, an added or changed hook, a changed RBAC object, a pod spec that newly reaches its node; warn: objects no longer listed; info: the same objects and hooks |
| KB155 | a custom resource (any API group Kubernetes does not serve itself) is deleted: kube-belay does not know what its controller does then | high |

`kubectl drain`: each eviction is shown as `EVICT pod/<name> (eviction)` and judged as a delete of that pod (KB104,
KB105…), with which controller starts a new one. `[r]` is not offered for it. An eviction that a
PodDisruptionBudget does not allow right now is answered with a 403 naming the budget, without asking
([how-it-works.md](how-it-works.md#kubectl-drain)).

The rules from KB122 to KB130 and KB155 came with v0.3.0; KB118, KB132, KB134, KB142 and KB143
came with v0.4.0; KB136 to KB140, KB144 and KB145 are new in v0.5.0. Where a rule needs the live cluster (the
claims of a StatefulSet, the autoscalers, the pods a selector picks, including a NetworkPolicy being deleted) kube-belay reads it with your credentials, reads
only; when it cannot, a StatefulSet scale-down says that data loss is not ruled out (KB102), and the others say less,
never "no risk" for data.

Not a finding, on purpose: an `imagePullSecret`, an image change on a workload that already had its Secrets and its
service account, adding a container or a port, a port with no name, a NetworkPolicy that is
edited rather than deleted (and is not deny-all, which is KB129), a webhook's certificate or rules, an admission
policy whose rules are edited, pod-security audit or warn labels, tightening `enforce`, uncordoning a node, removing
a taint, a PreferNoSchedule taint, resuming a Job or CronJob, removing a DaemonSet's `nodeSelector` label. KB138 looks
at pods that exist now: a Secret only an Ingress uses for TLS, or one only a CronJob's next pod would need, is not
counted. For a volume that names no provisioner KB136 says "may": NFS and local volumes have nobody who deletes the disk. KB142 and KB143 do not see: a sidecar that reads another
container's environment through `shareProcessNamespace`, a changed command in a container that already had the Secret,
a CSI secrets volume, a projected token for another audience that a cluster still accepts, an authorizer other than RBAC. Not modelled at all: what operators, Helm hooks, webhooks with side effects or your
application do after a change. The blast radius of a delete is worked out from the live cluster in phases with a
2-second budget each; when one runs out, the numbers say "at least" and KB109 says so.
