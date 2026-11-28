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
| KB102 | a PVC or PV is deleted, directly or with its owner or namespace, and the volume's reclaim policy is Delete; or its volume could not be read | critical |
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
| KB116 | the pod template changes: rolling restart (image changes named; `kubectl rollout restart` named as such) | info |
| KB117 | a PodDisruptionBudget allows no voluntary disruption (`0`, `"0%"`, `"100%"`, however spelled: `"00%"`, `"0100%"`) or selects every pod of its namespace (drains stop); an integer `minAvailable` equal to the replicas is not judged | high |
| KB119 | a Service of type LoadBalancer, NodePort or ExternalName, with externalIPs, or a change of these; a new Service named `kubernetes` (outside default) or `kube-dns` (outside kube-system); an Ingress created or its hosts, TLS or backends changed; an EndpointSlice labelled for a Service or an Endpoints written (where that Service's traffic goes); a Gateway API Gateway or route written | high (an EndpointSlice or Endpoints the controller wrote, with Pod references only: warn) |
| KB120 | an HPA is created, or its minimum or maximum goes down, or its target or its metrics (what it scales on and the target value) change | high |
| KB121 | `aws-auth`, `coredns`, `kube-proxy`, `kubeadm-config`, `kubelet-config` or `extension-apiserver-authentication` in kube-system, or `cluster-info` in kube-public, is created, changed or deleted | high (`aws-auth`: critical) |
| KB131 | a binding grants cluster-admin, admin, edit or a role with dangerous rules, or binds a broad group; a role gains `*`, escalate, bind, impersonate, pods/exec or attach (create or get), pods/ephemeralcontainers, token minting, nodes/proxy, CSR approval, webhook changes or an aggregation label | critical (reading Secrets, creating pods or workloads, changing nodes: high) |
| KB141 | a Pod or a workload's pod template is privileged, uses hostPID/hostNetwork/hostIPC or a hostPath volume, or adds a dangerous capability; on an update, when such a template changes | high |
| KB133 | a Secret is created, changed or deleted (keys named, values never shown) | warn |
| KB135 | a write empties, shortens or removes a stored Secret value, or empties or removes an annotation (lengths named) | high |
| KB151 | the API server refuses the write in the dry run; nothing is sent | info |
| KB152 | the write could not be simulated (a webhook without dry-run support, a timeout, an aggregated API) | critical when the write could be (any delete, RBAC), else high |
| KB153 | the API server warned on the dry run | warn |
| KB154 | a Helm release record is written with content its stored revision does not have (every record create), or cannot be read, or its name, labels and content disagree; lists the objects and hooks it tells Helm to manage and run. A status-only rewrite has none | high |

`kubectl drain`: each eviction is shown as `EVICT pod/<name> (eviction)` and judged as a delete of that pod (KB104,
KB105…), with which controller starts a new one. `[a]` and `[r]` are not offered for it. An eviction that a
PodDisruptionBudget does not allow right now is answered with a 403 naming the budget, without asking
([how-it-works.md](how-it-works.md#kubectl-drain)).

Planned, not in this version: KB118 removed containers or ports, KB132 changes to
webhooks, admission policies and NetworkPolicies, KB134 node changes. Not modelled at all: what operators, Helm hooks, webhooks with side effects or your
application do after a change. The blast radius of a delete is worked out from the live cluster in phases with a
2-second budget each; when one runs out, the numbers say "at least" and KB109 says so.
