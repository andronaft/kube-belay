# kube-belay: design (as built in v0.1)

This is the architecture note from the design brainstorm of 28.11.2026 (working name then: kube-leash, rule ids
LS…), updated to what v0.1 actually does. Where the build differs from the note, section 10 lists the change and the
reason. What is proven and how is in [tested.md](tested.md); the threat model is in [threat-model.md](threat-model.md).

---

## 0. One paragraph

`kube-belay serve --context prod` starts a local HTTPS reverse proxy on `127.0.0.1` that holds the real credentials of
one kubeconfig context, writes a separate kubeconfig for the agent that points at the proxy with a random per-session
token, and shows an approval prompt **in the person's own terminal** (the one that ran `serve`). The agent, started
elsewhere with that `KUBECONFIG`, talks Kubernetes as usual. Reads stream through. Every write is first replayed
against the API server with `dryRun=All`; the proxy reads the object as it is now and, for deletes, computes a blast
radius from the live cluster; deterministic consequence rules turn that into findings in plain words; the policy file
decides `allow`, `ask` or `deny`; on `ask` the person presses a key. The buffered request is then forwarded byte for
byte, or refused with a Kubernetes `Status` the agent can read. Every request, finding, verdict and decision goes to a
hash-chained JSONL log. Nothing is installed in the cluster.

**It is a seat belt for an honest-but-reckless agent, not a security boundary against a hostile one.** The agent runs
as the same OS user and can read `~/.kube/config`. The README says so on the first screen.

---

## 1. Interception

**A local HTTPS reverse proxy in front of kube-apiserver is the only interception point.** There is no kubectl
wrapper: the proxy sees the real operation (resolved object, patch body, propagation policy) for every client that
uses a kubeconfig (kubectl, helm, client-go programs, MCP servers), and it can dry-run exactly the bytes that will be
sent.

### 1.1 TLS, token and the agent kubeconfig (`internal/session`)

- At start, an in-memory ECDSA P-256 CA and a leaf certificate for `127.0.0.1`, `::1` and `localhost`, valid for the
  session (max 24 h). The CA certificate goes into the agent kubeconfig as `certificate-authority-data`; private keys
  never touch disk.
- Listener: `127.0.0.1:<random port>`, `--port` to pin it. There is no flag to listen elsewhere.
- Agent authentication: a 32-byte random bearer token per session, compared in constant time. A request without it
  gets `401` and nothing goes upstream: any local process can connect to a loopback port, and without the token the
  proxy would hand it the person's cluster rights.
- The agent kubeconfig is written with mode `0600` to `~/.local/state/kube-belay/<context>/agent.kubeconfig`
  (`$XDG_STATE_HOME` honoured; `--kubeconfig-out` to change it). It holds one context, `belay-<original>`, so the
  agent's transcript and `kubectl config current-context` show it is behind kube-belay, and `use-context` of the real
  one fails inside it.
- HTTP/2 is offered to clients; upgrades (exec, attach, port-forward) arrive on HTTP/1.1, as client-go forces for
  SPDY and WebSocket.

### 1.2 Real credentials (`internal/upstream`)

The proxy loads the kubeconfig with `clientcmd.NewNonInteractiveDeferredLoadingClientConfig` (honouring
`--kubeconfig`, `$KUBECONFIG`, `--context`) and builds the upstream transport with `rest.TransportFor`, so every
credential type client-go supports works: client certificates, static and file tokens, exec plugins
(`aws eks get-token`, `gke-gcloud-auth-plugin`, `kubelogin`), proxy URL and TLS server name. Exec plugins run inside
the `serve` process, in the person's terminal. (An exec plugin is proven mechanically on envtest and kind with a simulated plugin; the real cloud plugins are not tested: tested.md A10.)

Upgrade requests use a second transport built from `rest.TLSConfigFor` with ALPN `http/1.1` only, wrapped with
`rest.HTTPWrappersForConfig` for authentication: an upgrade cannot run over HTTP/2.

The agent's `Authorization` header is removed before forwarding; the upstream transport adds the real one. kube-belay's
own reads use `rest.NoWarnings`, so deprecation warnings from its blast-radius reads do not print into the approval
terminal; the agent's own responses are forwarded raw, warnings included.

### 1.3 Traffic types

| Traffic | Behaviour | Proven |
|---|---|---|
| `watch` | read; streamed with `httputil.ReverseProxy{FlushInterval: -1}`, never buffered | envtest |
| `logs -f` | read; streamed the same way | not here (no kubelet); kind job |
| exec, attach, port-forward (WebSocket or SPDY) | classified as **connect** before the upgrade (the command is in the query); on allow, `ReverseProxy` splices both directions | in part, see tested.md A1 |
| client-side `kubectl apply` | `GET`, then `POST` or strategic-merge `PATCH`; only the write is gated | envtest |
| `kubectl apply --server-side` | `PATCH` with `application/apply-patch+yaml`; dry run takes the same body | envtest |
| `kubectl delete -l`, `delete -f` | one `DELETE` per object | envtest |
| deletecollection (client-go) | one `DELETE` on the collection; the dry run lists the items | envtest |
| requests the API server will treat as a dry run (`dryRun=All`; for a `DELETE` with a body, `dryRun` in the body) | class `dry-run`: forwarded, logged | unit, fake upstream, envtest |
| an `Upgrade` header on anything but exec, attach, port-forward, proxy | a write is refused (`400`); a GET is asked as `unknown` | unit, fake upstream, envtest |
| aggregated APIs (an APIService backed by a Service) | writes are not dry-run (KB152, critical); GETs of their subresources (`console`, `vnc`) are `unknown` | fake upstream |
| discovery, OpenAPI, `/version`, health | `discovery`: streamed, never gated or printed | envtest |
| write bodies | buffered (needed twice), cap 3 MiB, bigger → `413` | fake upstream |
| protobuf bodies | forwarded as is; dry run asks for a JSON answer; protobuf `DeleteOptions` decoded | unit, envtest |
| held requests | kubectl's default request timeout is 0, so it waits | envtest |
| client-go retries | client-go retries 429 by itself (11 requests for one 429), so "held" is always `403` | fake upstream |

### 1.4 Helm

Each write Helm sends is dry-run and judged on its own. `[r]` (yes to the rest) covers the new ConfigMaps,
ServiceAccounts and ClusterIP Services of one Helm command, never Deployments, Secrets, changes or deletes (see 5.2),
and the prompt labels Helm release records (`sh.helm.release.v1.<release>.v<revision>`, and the
`owner=helm` list that reads them) as Helm's bookkeeping.

**Release grant** (`internal/proxy/helm.go`, round 2, narrowed in round 3). Helm's first request of each command is a
read of the release's records (`list secrets?labelSelector=name=<release>,owner=helm`, or a `get` of one record). Before
that read is asked, kube-belay lists the same selector with the person's credentials and names, in the prompt, the
genuine records (name `sh.helm.release.v1.<release>.v<N>`, type `helm.sh/release.v1`, same namespace) and every other
Secret the selector matches; the prompt says that Helm release records contain the chart's values, which may include
passwords, and that the agent's Helm reads them. Only a yes to such a read starts a grant, keyed by connection
(address and user agent), namespace and release: that connection's record reads, record deletes and status-only record
writes pass as `HELM` lines until the connection is quiet for 30 s (10 minutes at most). The connection is whatever
client sends on it; kube-belay cannot tell Helm from a program that says it is Helm. Every answer to a record read, approved or covered, goes through
`filterHelmAnswer`: a `SecretList` keeps only genuine records, a single Secret that is not one loses its values, any
other kind is withheld. A record write is covered only when its dry run stores (or its delete removes) a genuine record **and** KB154
(`internal/consequence/helmrecord.go`, round 4) has nothing to say: the record's `data.release` is decoded (base64,
gzip, JSON) and compared with the stored revision's without `info` and the hooks' `last_run`; its name, revision and
`owner`/`name`/`status`/`version` labels must agree with it. Every record create, every rewrite that changes the
manifest, hooks, chart or values, and every record kube-belay cannot decode is KB154 (high) and asked on its own, with
the objects (kind, namespace, name) and hooks (event, kind, name) it tells Helm to manage and run.
Round 2 also started the grant from a yes to any object whose `meta.helm.sh/release-name` annotation named the
release, and passed record lists unfiltered: the agent annotated its own ConfigMap, got a yes, and read the release's
values; a Secret it labelled `owner=helm` came back with its values (R3-C1). Rounds 2 and 3 trusted any genuine record
write under the grant; a forged record then steered the person's own `helm upgrade` (deleted an object never in the
chart) and `helm uninstall` (ran a hook nobody saw), R4-C1. A simpler rule was chosen over checking a record against
the writes the same connection made: Helm writes the record before the objects, so at the record's create there is
nothing to check it against yet. What is left: kube-belay does not check that the objects later written match the
record's list, and it does not dry-run the record's objects at once. envtest `TestR2HelmPromptCounts`: install, upgrade
and uninstall of `helm create`'s chart, 11 prompts (10 with `[r]`; 12 and 11 after round 4, 10 and 9 before it); rollback 2 (measured). Hooks of kind
Job or Pod are not tested.

---

## 2. Classifying a request (`internal/classify`)

### 2.1 Parse

kube-belay parses the URL with its own parser (about 150 lines) that follows the API server's layout: `/api/v1/…`,
`/apis/<group>/<version>/…`, `namespaces/<ns>/<resource>/<name>/<subresource>`, the deprecated `/watch/` prefix, and the
namespace `status` and `finalize` subresources. It yields verb (`get`, `list`, `watch`, `create`, `update`, `patch`,
`delete`, `deletecollection`, or a connect verb), group, version, namespace, resource, subresource and name, plus:
`dryRun=All` from the agent, `watch`, the exec `command` and port-forward `ports`, `Impersonate-*` headers, user agent,
content type and the body's sha256.

### 2.2 Classes and default actions

| Class | Examples | Default |
|---|---|---|
| `discovery` | non-resource GETs: `/api`, `/apis/*`, `/openapi/*`, `/version`, health | allow, not printed |
| `read` | `get`, `list`, `watch`; `pods/log` | allow |
| `sensitive-read` | `get`/`list`/`watch` of Secrets | **ask** (values would go into the model's context); a `get`/`list` that asks for a Table passes as names only (§5.4) |
| `review` | `selfsubjectaccessreviews`, `subjectaccessreviews`, … (`kubectl auth can-i`) | allow |
| `dry-run` | a write the API server will treat as a dry run (for `DELETE` with a body: the body decides) | allow, logged |
| `write` | `create`, `update`, `patch`, `delete`, `deletecollection`, also on `scale`, `status`, `eviction`, `binding` | dry run → findings → policy (default ask) |
| `connect` | `pods/exec`, `pods/attach`, `pods/portforward`, `*/proxy`, `pods/ephemeralcontainers` | **ask**, the prompt shows the command or ports |
| `credential` | `serviceaccounts/token` create, CSR create and approval, `tokenreviews` | **deny** |
| `impersonation` | any `Impersonate-*` header | **deny** (never stripped silently) |
| `unknown` | anything else | ask |

---

## 3. Dry run and consequences

### 3.1 Turning a write into a simulation (`internal/simulate`)

For a write `R` (buffered, at most 3 MiB):

1. **Before.** For `update`, `patch`, `delete`: `GET` the same path (same subresource), JSON. `404` → no Before. For
   `create` with a name in a JSON body: `GET` that name, escaped once (round 1, C2: it was escaped twice, so any name
   with a space or a control character failed the read and, with it, the whole dry run). A failed read no longer
   stops the dry run: the API server's answer is still judged (KB131 needs only that), and the simulation is marked
   unknown.
2. **After.** Send `R` again with `dryRun=All` added to the query, the same body and content type, `Accept:
   application/json`, with the real credentials. **For `DELETE` the dry run always carries its own `DeleteOptions`
   body with `dryRun: ["All"]`**, whatever the agent sent, because the API server reads options from the body when
   there is one and then ignores the query parameter (`internal/deleteopts`; the rule is checked against
   kube-apiserver in the envtest `TestServerDeleteDryRunRule`). A JSON body is changed in place, so fields this build
   does not know are kept. A body that cannot be read (neither JSON nor protobuf `DeleteOptions`) is not sent at all.
   The same rule decides whether the agent's own request is a dry run: a `DELETE` with a body is one only if the body
   says so (round 1, C1).
3. **Outcomes.**
   - `2xx` → `Simulation{Before, After, Warnings}`; warnings come from the `Warning` headers.
   - `4xx` `Status` (invalid, immutable, conflict, forbidden by admission, quota, not found) → the real write would fail
     the same way. **Nothing is forwarded**; the agent gets the API server's own error from the dry run, with
     kube-belay's findings (KB151, and KB111/KB112 for immutable fields) as warnings. A rule can still deny it.
   - A webhook without dry-run support, `5xx`, `429`, a transport error, or an aggregated API (not dry-run at all,
     see §2) → KB152 `consequence-unknown`, except a 429 on `pods/eviction` that carries the DisruptionBudget cause or
     message: that is a refusal of the real write, answered to the agent as 403 (`message.EvictionRefused`), nothing
     sent, nobody asked. Unknown means the worst case: KB152 lists the rules it could not rule out
     (`possible`: for any delete KB102, KB104, KB105, KB106; for RBAC KB131; …), is critical when one of them is, and
     the policy's `when` clauses treat those rules as found.
4. **Noise** is removed from both sides before comparing: `status`, `managedFields`, `resourceVersion`, `generation`,
   `uid`, `creationTimestamp`, `selfLink`, the `last-applied-configuration` and `deployment.kubernetes.io/revision`
   annotations. `Scale.spec.replicas`, which the API server omits at 0, is filled in.
5. **Diff** = leaf changes Before → After in both directions (removed keys show as `<removed>`), with quantities
   compared by value (`500m` = `0.5`) and Secret values redacted.

### 3.2 Deletes: blast radius (`internal/blast`)

A dry-run `DELETE` returns only the object, so kube-belay computes the reach of a delete from the live cluster with
its own credentials, reads only, within a 2 s budget (`blastBudget`); discovery is cached for 30 s.

| Target | What is computed |
|---|---|
| Any namespaced object, propagation not `Orphan` | dependents by `ownerReferences[].uid`, transitively, over every listable namespaced resource in the namespace (from discovery) |
| `Orphan` | the direct dependents, reported as left without an owner |
| StatefulSet with `persistentVolumeClaimRetentionPolicy.whenDeleted: Delete` | its claims (`<template>-<name>-<ordinal>`) |
| PersistentVolumeClaim (direct, by cascade or in a namespace) | bound PV from `spec.volumeName`, its reclaim policy and size; for an unbound claim the StorageClass reclaim policy; pods that mount it |
| PersistentVolume | its reclaim policy and claim |
| Namespace | every listable namespaced object in it, counted by kind (Events left out) |
| CustomResourceDefinition | its instances in all namespaces |
| pods in the blast | how many stop and how many run now; Services whose every selected pod is in the blast |
| Service | the pods it selects |
| finalizers on the target | listed |
| deletecollection | the items of the dry-run list, and their dependents in the namespace |

The walk runs in three phases, each with its own `blastBudget`: the target's own facts (a claim's volume and reclaim
policy, a StatefulSet's claims, a CRD's instances, a namespace's claims), then the dependents walk (priority types
first, then the rest, 8 LISTs at a time, paged by 500, at most 5000 objects per type), then what the walk found.
When a phase runs out of time or a list is refused the blast is **incomplete**: every number reads "at least", and
KB109 says so. KB109 is critical unless data loss was ruled out (every claim the delete can reach was read, or the
namespace has none), and its `possible` rules count for the policy. A claim whose volume cannot be read gives KB102
"may be destroyed", never silence (round 1, H3).

### 3.3 Rules (`internal/consequence`)

Deterministic code, no model. Severities: `critical`, `high`, `warn`, `info`. 26 after round 3 (20 after round 1,
KB141 in round 2, KB117, KB119, KB120, KB121 and KB135 in round 3), each with tests:

| ID | Name | Fires when | Sev |
|---|---|---|---|
| KB101 | delete-namespace | a Namespace is deleted; objects counted by kind | critical |
| KB102 | delete-data | a PVC/PV whose volume has reclaim `Delete` is deleted, directly or by cascade or namespace | critical |
| KB103 | delete-crd | a CRD with instances is deleted | critical |
| KB104 | stops-pods | a delete stops pods | high |
| KB105 | breaks-traffic | a Service loses all its pods, or a Service with pods is deleted | high |
| KB106 | blast-size | more than 10 objects (threshold configurable) | high |
| KB107 | orphans | `Orphan` leaves dependents running | info |
| KB108 | finalizers | the target has finalizers | info |
| KB109 | blast-incomplete | the blast radius could not be worked out completely | critical, or high when data loss is ruled out |
| KB111 | selector-change | the API server refuses a workload selector change; the text warns that delete-and-recreate stops the pods | high |
| KB112 | immutable-field | another immutable field is refused (StatefulSet spec, Job template, Service clusterIP, PVC class, immutable ConfigMap/Secret …) | high |
| KB113 | traffic-change | a Service's selector or ports change; pods behind it before → after | high |
| KB114 | scale-down | replicas → 0 or a drop of 50 % or more (configurable), on the object or `/scale` | high |
| KB115 | recreate-rollout | template change with `strategy: Recreate` | high |
| KB116 | rolling-restart | template change: rolling restart of N pods, image changes named | info |
| KB117 | pdb-block | a PDB allows no voluntary disruption (maxUnavailable 0, minAvailable 100%, the number parsed) or selects every pod of its namespace | high |
| KB119 | exposure | a Service of type LoadBalancer, NodePort or ExternalName or with externalIPs is created, or its type, externalIPs, load balancer source ranges or external name change; an Ingress is created or its hosts, TLS, backends or class change; a new Service `kubernetes`/`kube-dns` outside its usual namespace; an EndpointSlice labelled for a Service, an Endpoints, a Gateway API Gateway or route is written | high (the endpoint controller's own slice with Pod references: warn) |
| KB120 | autoscaler-limits | an HPA is created, or its minimum or maximum goes down, or its target or metrics change | high |
| KB121 | cluster-config | a ConfigMap the cluster reads (`aws-auth`, `coredns`, `kube-proxy`, `kubeadm-config`, `kubelet-config`, `extension-apiserver-authentication` in kube-system, `cluster-info` in kube-public) is created, changed or deleted | high (`aws-auth` critical) |
| KB131 | rbac-escalation | a binding to cluster-admin, admin, edit or a role whose rules are dangerous (the bound role is read), broad group subjects; a role gaining `*`, escalate/bind/impersonate, pods/exec or attach (create or get), pods/ephemeralcontainers, token minting, nodes/proxy, CSR approval, webhook changes, aggregation labels; only what changes counts on an update | critical (reading Secrets, creating pods or workloads, changing nodes: high) |
| KB141 | privileged-pod | a Pod or a workload's pod template (Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, CronJob, ReplicationController, PodTemplate) is privileged, uses hostPID/hostNetwork/hostIPC or a hostPath volume, or adds one of SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE, SYS_RAWIO, DAC_READ_SEARCH, DAC_OVERRIDE, BPF, PERFMON, SYS_BOOT, SYS_TIME, MKNOD, NET_RAW, SYS_CHROOT, SETFCAP or ALL; on an update when such a template changes | high |
| KB133 | secret-change | Secret created, changed or deleted; key names only | warn |
| KB135 | secret-erase | a write empties, shortens or removes a stored Secret value, or empties an annotation value; lengths only (Helm records may shrink) | high |
| KB151 | server-rejected | the dry run is refused; nothing is sent | info |
| KB152 | consequence-unknown | the write could not be simulated | critical when the write could be (any delete, RBAC), else high |
| KB153 | server-warning | the API server warned on the dry run | warn |
| KB154 | helm-record | a Helm release record is written with content its stored revision does not have, cannot be read, or disagrees with its name and labels; objects and hooks listed | high |

Planned (design rules not in v0.1): KB118 removes-container-or-port, KB132 guardrail-change, KB134 node-change.
They shipped later, narrower than this line: a removed container or named port, a guardrail removed or weakened, a
node deleted, cordoned or tainted. What they still do not cover is in [rules.md](rules.md). The
Secret diff shows a changed value as its length (`(redacted, 11 bytes) → (empty)`), never the value.

Allowed writes carry their findings back as `Warning: 299 - "kube-belay: KB116 …"` headers, which kubectl prints;
held, rejected and denied writes carry the findings of severity `warn` and above.

---

## 4. Reuse of k8s-guardian

v0.1 copies a small core of [k8s-guardian](https://github.com/andronaft/k8s-guardian) `internal/diff/diff.go` at commit
`bb0a0d3` (Apache-2.0, same author) into `internal/consequence/diff.go`, rewritten from `yaml.Node` to
`map[string]any`: `walk`, `namedList`, `byName`, `join`, `render`, `redact`, the Service port comparison
(`servicePorts`) and the image comparison from `rollout`. The file header names the source and commit. `walk` was
changed to compare two full objects in both directions (guardian compares a local manifest, which may leave fields
out, with the live object). The selector and immutable-field checks did not need copying: kube-belay reads them from
the API server's refusal of the dry run. Guardian's Deployment/Service test case is ported in
`internal/consequence/rules_test.go`.

Later, as the note proposed: a shared public `pkg/consequence` in guardian that both projects import, once guardian's
TUI and AI dependencies are out of its main module.

---

## 5. Approval

### 5.1 The channel

`kube-belay serve` runs the proxy and the approver in one process, in the person's terminal. **There is no approval
API in v0.1**: no socket, URL, file or subcommand. The agent runs as the same user and could use any of those; the
only way to approve is a keypress in the `serve` terminal, which the agent could reach only by injecting keystrokes
into another window. `serve` refuses to start without an interactive terminal.

The approver is behind an interface so a `watch` window can be added later without touching the proxy:
`approve.Queue` holds pending asks (oldest first), and an `approve.Frontend` (`Run(ctx, *Queue)`) takes asks and
answers them. v0.1 has one frontend for people (`approve.TTY`) and one for the demo build only (scripted answers,
compiled in with `-tags belaydemo`, which normal builds and `go install` do not use).

### 5.2 The prompt

```
──── kube-belay ─ request #39 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete…
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 PersistentVolumeClaim data is destroyed: volume pv-shop-data (…) has reclaim policy Delete, …
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:49832
  Approve? [y] yes  [n] no  [m] no, with a note  [d] full diff
```

`y` allow once (with a critical finding: `y` and then the word `yes`); `n` deny; `m` deny with a note that goes to the
agent; `d` the details: the whole request body, indented and wrapped, never cut (Secret bodies hidden), and every exec
argument. (`a`, "allow similar writes for 10 minutes", existed until v0.3 and was removed: a yes covers the request
it answers.) Keys typed before a prompt is drawn, and in the 0.4 s after (`approve.Guard`), are
flushed from the terminal and never answer it; keys are read without a buffer (round 1, H1). A bell rings on each new
prompt. Everything the console prints passes through `internal/textsafe`: control, bidi, format, default-ignorable,
variation-selector and non-ASCII space characters from the agent or the cluster are shown as visible escapes (round 1,
H2; round 2, R2-M4), and `Printf` makes every string argument one line, so only kube-belay's format strings start a
line (R2-H4). While a prompt is up the console is held: other lines wait until the answer (at most 200, then
counted), and the key line names the request it answers (R2-M1).

Several asks from one client (the same TCP connection and user agent) that wait at the same time are shown as one
list, the most severe first, each with its changed fields and ⚠ facts, with `[y]` yes to the **plain** ones (and the
rest), `[n]` no to all, `[o]` one by one. `[r]` on a single ask (a write in a namespace without a high finding, not in
`kube-system`, `kube-public` or `kube-node-lease`) approves it and starts "the rest": up to 20 more plain writes from
the same connection in the same namespace pass, 10 s idle and 2 minutes at most, each still dry-run, printed and logged
with its count. Plain is `approve.RestCovers`: the creation of a **new** object (the dry run read none) of kind
ConfigMap, ServiceAccount or Event, or a Service of type ClusterIP without externalIPs, with no finding above info, in a
namespace that is not one of the three. Round 2's list also held updates, patches, Services of every type, PVCs,
Ingresses, HPAs and PDBs, and the round-3 review showed each doing harm unseen (R3-H2). Pods and everything with a pod
template, RBAC, Secrets, custom resources (their operators may start pods), webhooks, CRDs, nodes and namespaces were
never covered (R2-H1).

When more than 10 asks were raised in the last minute (`approve.FloodAsks`; everything on the session's kubeconfig
counts), the box says how many and offers `[p]`: no, and for 5 minutes every request that would ask is refused by
kube-belay with `message.Paused`; refusals during the burst carry no count since wave 1 (`message.Flood` was removed); the person's box shows it (R3-L3). A create prompt names the object (from the dry-run answer) and lists its facts:
images, replicas, service account, ports, mounted Secrets, and `⚠` lines for privileged containers, `hostPath`,
host namespaces, added capabilities and root users.

### 5.3 While the request waits

1. The HTTP call is held open up to `holdTimeout` (default 100 s, `--wait`). kubectl has no request timeout by default;
   the binding limit is the agent's own tool timeout (Claude Code's Bash tool: 2 minutes).
2. Answered in time: allow → the request is dry-run again; if what the person saw changed (the digest of the
   dry-run state, every changed field with its whole value, the facts of a new object and the findings; not just the
   `resourceVersion`, which a controller writing `.status` moves all the time: round 1, M1; whole values: R2-M6), it
   is asked again ("you approved it, but … while you were reading"); otherwise the buffered bytes are forwarded.
   Deny → `403`.
3. Not answered in time, or the client went away: `403` with the held text; the prompt stays. A later yes becomes a
   **one-shot grant** for the request fingerprint `sha256(context, method, path, query without dryRun, body sha256)` for
   15 minutes, together with a digest of what the person saw. The retry passes once if its dry run shows the same,
   and is asked again otherwise. (kubectl's client-side apply retry sends the same bytes: proven.) A retry that
   arrives while the first ask is still on screen joins it instead of opening a second one, but only when its own dry
   run has the same digest; otherwise it is a new ask that says why (R2-H2).
4. Never `429`/`503`/`Retry-After`.
5. A yes to exec or port-forward also covers kubectl's identical retry for 30 s: kubectl tries WebSocket (GET) and
   falls back to SPDY (POST) on the same URL, so for connect requests the fingerprint ignores the method.
6. Several asks queue in the prompt, oldest first.
7. A **no** to exec or port-forward also answers kubectl's identical retry over the other protocol for 30 s, with the
   same note, without asking again.
8. The client gives up first (its own `--request-timeout`, or the agent's tool kills it): the prompt closes ("CLOSED
   #N: the agent stopped waiting"), nothing is sent, and the log records `abandoned` by `agent`. A late grant needs the
   hold timeout to run out first, which kubectl's default (no timeout) allows.
9. `serve` stops (Ctrl-C): every waiting request gets a 403 that says the user stopped kube-belay and what
   "connection refused" will mean from now on; the server then shuts down with 3 s for open requests. The log
   attributes these refusals to `kube-belay`, not to the person.
10. A write whose dry run changes nothing (an update or patch with no changed field, no finding at `warn` or above,
    and the same field owners in `managedFields` apart from their times) passes without a prompt and is logged with
    `by: kube-belay`. A rule that denies still denies.

### 5.4 Secret tables

Since round 2 a plain list of Secrets also passes, with every value emptied (`hideSecretValues`), and so does every
other answer on Secrets that is not an approved read. Since round 3 each Secret emptied this way carries the annotation
`kube-belay.dev/values-removed`, and a write whose dry run (or, when there is none, whose body) carries it is refused by
kube-belay without asking (`redactedRoundTrip`, `message.RedactedSecretWrite`): written back, the emptied values would
erase the stored ones (R3-H1). No legitimate write needs the mark. A Secret write whose dry run has type
`kubernetes.io/service-account-token`, or adds the service-account annotation, is reclassified as `credential` before
the policy decides (R3-M3).

`kubectl get secrets` asks for `application/json;as=Table` with a plain-JSON fallback. For a `get` or `list` of Secrets
whose `Accept` asks for a Table (and not `includeObject=Object`), kube-belay forwards the request with only the Table
media types in `Accept`, reads the answer, refuses it unless it is a `meta.k8s.io` Table, and cuts each row's object to
`name`, `namespace`, `labels`, `uid`, `creationTimestamp` and `resourceVersion` (annotations go:
`last-applied-configuration` can hold every value). That passes without a prompt and is logged. Watches of Secrets,
`-o yaml`, `-o json` and anything else are asked as before, and the prompt says that values go to the agent.

### 5.5 Observe mode

`serve --observe` forwards every request. Writes are still dry-run and judged; the serve screen prints `OBSERVE would
ASK/DENY/pass …` with the findings, the log records `by: observe` with what would have happened, and the agent gets a
warning on every write. On exit `serve` prints the counts (writes, would ask, would deny, refused by the dry run), the
top findings and a suggested `belay.yaml` (ask rules for high and critical findings and big deletes, and one `allow`
rule per namespace and resource that only had asks without high findings), also written to
`~/.local/state/kube-belay/<context>/suggested-belay.yaml`. Observe mode protects nothing.

kubectl prints the `403` as `Error from server (Forbidden): <message>`; the texts are in `internal/message` and in the
README.

### 5.6 Raising the bar against bypass

- The agent kubeconfig holds only the `belay-…` context and a token that works only against kube-belay.
- `kube-belay doctor` lists readable kubeconfigs and their contexts, credential plugins, shell profiles setting
  `KUBECONFIG`, cloud CLIs with saved sign-ins, a Docker socket, `KUBECTL_EXTERNAL_DIFF`, a `kuberc`; it prints names
  only.
- The log records the user agent and TCP peer of every request.

---

## 6. Policy file (`internal/policy`)

Location: `--policy` (`builtin` for the built-in default), else `$XDG_CONFIG_HOME/kube-belay/belay.yaml`, else the
built-in default. `./belay.yaml` is read only when `--policy` names it: the folder serve starts in is usually the
agent's, and the agent can write there (R2-H3). `serve` prints the file it loaded with its sha256, and every setting
weaker than the built-in defaults (`WEAKER THAN THE BUILT-IN DEFAULTS: …`: class defaults, disabled rules, raised
thresholds, allow rules, a missing critical-findings rule). It reads the file every 3 s and prints and logs
(`policy_changed`) a change; it never reloads.
`kube-belay policy check [file]` validates and warns; `--print-default` prints the built-in policy, `--rules` the rule
catalogue. An annotated example is [examples/belay.yaml](../examples/belay.yaml) (moved out of the repository root so that
`serve` in the checkout does not pick it up). `policy check` also warns about resource names that are not built-in,
namespaces that look like typos of the well-known ones, and rules whose classes and verbs can never match.

```yaml
apiVersion: kube-belay.dev/v1alpha1
kind: Policy
defaults: {read: allow, sensitiveRead: ask, write: ask, connect: ask, credential: deny, impersonation: deny, unknown: ask}
holdTimeout: 100s
blastBudget: 2s
consequences: {disable: [], thresholds: {KB106: 10, KB114: 50}}
rules:
  - name: kind-writes-pass
    match: {contexts: ["kind-*"], classes: [write]}
    action: allow
  - name: no-data-loss
    when: {findings: [KB102]}
    action: deny
    message: "This would delete a volume with data. Ask the user to do it themselves."
```

Semantics:

- `match` keys (all optional, ANDed; list items ORed; `*` matches any text, `/` and `.` included): `contexts`,
  `clusters` (server URL), `namespaces` (`""` = cluster-scoped; a Namespace object counts as in itself), `resources`
  (`deployments`, `apps/deployments`, `pods/exec`; a resource also matches its subresources), `verbs` (Kubernetes verbs
  plus `exec`, `attach`, `portforward`, `proxy`, `ephemeralcontainers`), `classes`, `names`, `userAgents`.
- `when` (needs a simulation, so it only matches simulated writes): `severityAtLeast`, `findings` (ORed),
  `deletes.moreThan`, `pods.moreThan`.
- **Strictest action wins** among all matching rules: `deny` > `ask` > `allow`; with none, the class default. One
  exception keeps a rule from silently lowering a built-in refusal: a rule that asks or allows does not match a
  `credential` or `impersonation` request (whose default is `deny`) unless it names that class in `classes:` (R3-L1);
  the banner lists ask rules that do, as it lists allow rules.
- A file found at `$XDG_CONFIG_HOME/kube-belay/belay.yaml` without `--policy` is used only when `LetsThrough` is empty;
  otherwise `serve` stops and asks for `--policy <file>` (R3-L5).
- Strict decoding: unknown keys, unknown verbs, classes and rule ids, bad severities, empty `when`, duplicate names and
  actions other than `allow`/`ask`/`deny` are errors with line numbers.
- Missing `defaults` keys and timeouts keep the built-in values, so a short file stays safe.
- **Built-in default:** the defaults above, plus `severityAtLeast: critical → ask` and `deletes.moreThan: 50 → ask`,
  which matter once a rule allows writes.
- The policy is read once; its file name and sha256 are in the log's `session_start` and every request line.

---

## 7. Audit log (`internal/audit`)

- Path: `$XDG_STATE_HOME/kube-belay/audit/<YYYY-MM-DD>-<session>.jsonl` (default `~/.local/state/kube-belay/audit/`),
  one chain per session (round 1, M2: two `serve` processes on one directory broke each other's chain), directory
  `0700`, files `0600`, `O_APPEND`, `fsync` after every line, an advisory lock while the session runs. `--log-dir`
  changes it.
- Events: `session_start`, `request` (with the verdict: `allow`, `deny`, `held`, `re-ask`, `rejected-by-server`, and
  who decided: `policy`, `person`, `grant`, `api-server`, `kube-belay`), `decision` (a person's answer after the
  request stopped waiting), `response` (the status of a forwarded write), `session_end`.
- Fields: `v, seq, ts, session, event, req, context, cluster, ua, peer, method, path, query, class, verb, group,
  resource, sub, ns, name, target, bodySha256, bodyBytes, exec, sim{state, beforeRV, changes, warnings, error, blast},
  findings, changes, policy{rule, action, file, sha256}, verdict{action, by, reason, waitMs, grant}, status, note,
  prev, hash`.
- Chain: each line is the JSON of the event without `hash`; `hash = sha256(those bytes)`, appended as the last field;
  `prev` is the previous line's hash, across a session's files and days; a session's first line has an all-zero
  `prev` and `seq` 1, and `seq` goes up by one. `kube-belay log verify` recomputes each session's chain, checks the
  `seq` numbers, names the first broken line, and says per session whether it starts at its beginning, ended with
  `session_end`, is still running (the lock), or lost its end. A cut at the very end is proven only with
  `--expect <hash>`, the last hash `serve` prints when it stops.
- Bodies are never stored, only their hash; diffs of Secrets are redacted. Other values are stored as they are:
  ConfigMap values in diffs, the exec command line, the query string, dry-run error texts (round 1, L8).
- Limit: the agent has the same user and can rewrite the whole chain consistently. `serve` prints the last hash when
  it stops. Mirroring hashes elsewhere is for later.

---

## 8. Code layout

```
cmd/kube-belay/        main; also works as kubectl-belay
internal/cli/          serve, log, log verify, policy check, doctor, --version; demo.go (belaydemo tag only)
internal/upstream/     kubeconfig → rest.Config, transports (normal and upgrade), dynamic and discovery clients
internal/session/      session CA and certificate, token, agent kubeconfig
internal/proxy/        the handler: auth → classify → simulate → blast → rules → policy → grants → ask → forward/refuse → log
internal/classify/     URL + method + headers → Request and class
internal/simulate/     dry-run replay, Before/After, DeleteOptions handling
internal/blast/        delete blast radius
internal/consequence/  rules KB…; diff.go adapted from k8s-guardian
internal/policy/       belay.yaml schema, strict load, Decide
internal/approve/      Queue, Frontend, TTY prompt, grants, rendering
internal/message/      texts for the agent
internal/audit/        JSONL writer with hash chain, Verify, Read
internal/kobj/         field access on unstructured objects
test/envtest/          integration tests on a real kube-apiserver with kubectl
test/envcluster/       a standalone envtest API server for trying kube-belay without kind
test/e2e/run.sh        the kind end-to-end test (CI)
demo/                  shop.yaml, agent.sh (scripted agent), answers.txt (scripted approver)
```

Dependencies: the standard library, `k8s.io/client-go`, `k8s.io/apimachinery`, `go.yaml.in/yaml/v3` (policy, strict),
`golang.org/x/term` (single-key prompt); `sigs.k8s.io/controller-runtime/pkg/envtest` only for tests and the
envcluster tool. No cobra, no LLM SDK, no SQLite, no CEL.

---

## 9. Scope

### v0.1 (this version)

`serve` with the prompt in the same terminal; `log`, `log verify`; `policy check`; `doctor`; `--version`.
Classification, streaming reads, upgrade passthrough, connect asks with the command. Dry-run replay for create, update,
patch (all four types, `/scale` included) and delete; blast radius for namespaces, PVC/PV, workloads, CRDs. 20 rules after round 1.
Policy with defaults, strict decoding, strictest-wins. Hold → `403` → late one-shot grant; re-ask on change; `a`
grants; Warning headers. Hash-chained JSONL log. Scripted demo and the kind test.

Round 1 (28.11.2026) added: the fixes of the code review (dry-run rule for deletes, escaping, unknown = worst case,
type-ahead, visible escapes, blast phases and KB109, narrower `a`, re-ask on what changed, one log chain per session,
aggregated APIs, KB131 on real power) and, for the first run, `make try`, `--policy builtin` and the loud rules line,
create facts, `[r]` and batch lists, no-op passes, Secret tables, the stop and give-up texts, the exec no for both
protocols, `--observe`, more `policy check` warnings, `log` attribution and `doctor` in the current folder.

### Out-of-band changes (round 2)

serve holds the person's credentials, so it can look at what it refused. `internal/proxy/outofband.go`: every write
that is refused, held or abandoned registers its object (each target of a deletecollection; the named object of a
create), at most 50 at a time. The baseline is the dry run's `Before` (exists, resourceVersion, generation,
deletionTimestamp, and a digest of the object without status and bookkeeping fields), so registering costs no request.
A background loop reads each object 2 s and 10 s after the refusal, then every 30 s, for an hour, and compares: gone,
created, being deleted, a new generation, or for kinds without a generation a new content digest (round 2 compared the
resourceVersion, which a kubelet's status updates move every few seconds). A write kube-belay forwards to a watched
object first compares the live object its own dry run read with the baseline, then re-reads the baseline (round 2 only
re-read, so one no-op write hid a change: R3-M2). When the list is full, the oldest object that was only held makes
room; objects the person or a rule refused are never pushed out, and a new one is not watched instead (printed once). A difference is printed as `!!! <object> was deleted NOT through kube-belay, after
kube-belay refused or held #13 on it …` with the newest managedFields entry, logged as `out_of_band`, and counted. It
sees nothing about objects it was never asked about, nor a change undone between two reads, nor who made a change; a
watch per object, or the audit log of the API server, would see more and is for later.

### Not in v0.1

- `kube-belay run -- <agent>` and a separate `watch` window (the approver interface is ready for it); a read-only
  status socket; `policy explain`; `init claude`.
- Helm release-aware review (one review of a whole release); a list of a whole `kubectl apply` before its first write
  (kubectl sends one write at a time and waits, so v0.1 offers `[r]` instead).
- Rules KB118, KB132, KB134; ServiceAccount power summaries for workloads (all shipped in v0.4.0); managedFields owners for
  `force` server-side apply; consumers of a changed ConfigMap.
- resourceVersion / uid preconditions on the forwarded request (v0.1 re-reads right before forwarding instead).
- A release: `.goreleaser.yaml` and a draft krew manifest are prepared (round 3), nothing is published; no Homebrew
  tap. Until then: `go install` or build from source.

### Tried, not shipped: quiet mode

Wave 3 built a quiet mode (`serve --policy quiet`) that let a closed list of ordinary changes through without a
prompt, and seven independent review rounds attacked it. It is not in this release. The code, its tests and its own
documentation are at tag `archive/w3-quiet`.

**What it was, at the end.** Off unless the person named a kubeconfig context and the namespaces exactly (no
wildcards; `prod` in any name, or a `prod` context pointing at the same server, refused at start; never next to a
policy file). A merge or strategic merge patch passed only when its whole dry-run diff against the stored object was
one of three shapes: an annotation under a domain the person named on a Deployment or StatefulSet; more replicas on a
Deployment (from 2, at most ×2 and +10 against the lower of the first-seen and the current replicas, 20 pods a
session in all, no autoscaler, a settled rollout); one container's image upgraded within its major version, same
repository and form, on a Deployment that was not paused. Around both Deployment shapes, every key of the spec and
pod template had to be on an allowlist built from the API types, and every volume pod-local. The body had to send
only values the dry run changed (the body-leaf rule). The write was dry-run and forwarded with the resourceVersion
kube-belay had read (a precondition), and the stored result was compared with the dry run afterwards (the
after-check), which switched quiet mode off on any difference. A flood limit, a no that blocked the object for an
hour, and accounting that printed every quiet write on its own line came with it.

**What each round proved.**

- Round 1: a JSON patch `copy` raced another registry's image in after the dry run; ConfigMap data was a script a pod
  then ran; scale ups had no bound in total, and a no could be split in two; a quiet patch took a field from the
  person's server-side apply owner.
- Round 2: an "annotation" write that also re-sent `privileged: true` undid the person's hardening made in the
  window; annotation keys tools act on passed (`janitor/ttl` deletes the object); downgrades passed; the scale bound
  counted from a base above the current replicas.
- Round 3: a race on the very field the quiet write set (the person's newer image, stored in the ~5 ms between dry
  run and write, was overwritten), and `$setElementOrder` undid the person's reorder of init containers.
- Round 4: no silent harmful pass; counting and wording faults.
- Round 5: data volumes other than claims (postgres on NFS); a rollout that stops the only pod (replicas 1,
  `maxSurge: 0`, `maxUnavailable: 25%`, also a KB125 bug outside quiet mode); a paused Deployment's image change that
  rolled out at an approved `rollout resume`.
- Round 6: the template around the diff was checked against a deny list, so privileged pods, host namespaces, the
  control plane, shared resource claims, old ReplicaSets during a rollout, migration init containers and
  unlisted tooling namespaces passed.
- Round 7: with `?timeout=` of about a millisecond the API server answered 504 and stored the write; quiet mode
  counted it as not stored and gave the pods back.

**What it saved.** On this repo's own list of 25 everyday actions (written by the author of quiet mode, reads
included): 20 prompts without it, 14 with it at the end (10 with the first version, 16 after round 1). Nothing for
Helm, which writes with server-side apply. On a real cluster fewer still, while rollouts settle and ReplicaSets
differ.

**The lesson.** Every guard that was a list of what to refuse fell to what the list did not name; only allowlists
held. A pass decided on a dry run needs a precondition on the real write, or someone else's change in between is
overwritten. Accounting must treat every ambiguous answer as possibly stored.

**Why `[r]` stays.** The plan removed `[r]` ("yes to this and the rest") only once quiet mode existed; without it,
`[r]` and the batch review stay as they are.

### Not built yet: `kube-belay run -- <agent>`

The proposal from the round-3 real-agent report, written down here and deliberately **not built in round 3**: it adds
new attack surface (a socket that approves writes, a sandbox launcher), and that needs its own design review and its
own adversarial round before it ships. Round 3 was for closing holes, not opening new ones.

**What it would do.** `kube-belay run -- claude` (or any agent command) starts `serve` without its prompt and the agent
as a child process with a scrubbed environment: `KUBECONFIG` set to the agent kubeconfig and nothing else
Kubernetes- or cloud-related (`AWS_*`, `GOOGLE_*`, `AZURE_*`, `KUBECONFIG` paths, `SSH_AUTH_SOCK`, `DOCKER_HOST`
removed), optionally under an OS sandbox that hides `~/.kube`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, kube-belay's
own state folder and the Docker socket (macOS `sandbox-exec` profiles, Linux bubblewrap or Landlock, or the agent's own
sandbox such as Claude Code's). Approvals move out of the agent's terminal: `kube-belay approve` (or `watch`) in a
second terminal connects to `serve` over a unix socket.

**Threat analysis.**

- *The approval socket is the new crown jewel.* Anything that can connect to it can approve. It must be a unix socket
  in a directory only the person's uid can enter (mode 0700, socket 0600), and `serve` must check the peer's uid on
  every connection (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` / `getpeereid` on macOS) and refuse any other uid. That
  stops other users, **not the agent**: the agent runs as the same uid unless the sandbox separates it. So the socket
  is only a boundary together with a sandbox that hides the socket's directory from the agent (or runs the agent as
  another uid). Without the sandbox, `run` is no stronger than today's `serve`, and the docs must say so.
- *The approver must stay a person.* The `approve` client must keep today's protections: the guard time and input
  flush, typed `yes` for critical findings, nothing read from files or pipes (`approve` refuses a non-terminal
  stdin), and a box that names the request. A tmux split of the agent's own terminal is wrong (an agent that can send
  keys to its pane can approve itself); a desktop notification may announce a request but must never answer one.
- *The protocol is input from a peer.* Even from the right uid, every frame is parsed strictly, sized, versioned, and
  answers only asks that exist (by id and digest, so a stale or replayed approval cannot approve a changed request).
- *Scrubbing is not sandboxing.* A scrubbed environment stops the agent from inheriting credentials; it does not stop
  it from reading `~/.kube/config` from disk. Each sandbox backend needs its own tests that the agent cannot read the
  hidden paths, reach the socket directory, or ptrace `serve`.
- *Failure must be closed.* If the sandbox cannot be set up, `run` must stop, not start the agent unsandboxed with a
  warning.

**Why not in v0.1.** Each of these is a place where a small mistake hands the agent its own approvals, which is worse
than the honest seat belt v0.1 is. It gets built with tests for each point above and reviewed as its own round.

### Tried, not shipped: a Claude Code hook over preview

**What it was, at the end.** `kube-belay hook claude-code`, a PreToolUse hook for Claude Code's Bash tool. For one
plain kubectl write (or `helm uninstall` / `helm rollback`) it ran `preview` on the agent's command before the
permission prompt and put the findings in it, as "ask"; it never answered "allow". By round 7 it refused any shell
metacharacter, rendered no chart, copied the `-f` files into a private folder, ran the client found once and checked
(not in a folder the agent can write, not a script or shim, the right version), pinned your kubeconfig's credential
plugin and ran it under a supervisor in an empty folder with an allowlisted environment, handed the client its token
through a pipe, previewed only your current context, and counted as "the agent's" every folder Claude Code's
settings let it write.

**What each review round proved** (each was an independent reviewer with probes on envtest, 29.11.2026):

1. A flag in front of the subcommand moved it: `kubectl --helm-command apply kustomize …` ran the agent's program,
   in `preview` too (7 holes).
2. `--` as a flag's value moved it again; a chart the agent wrote read your files and kubeconfig into the prompt and
   fetched a host (3).
3. A comma in `-f` and a symlinked folder read files outside the project; a second lookup of kubectl raced with the
   agent; a version-manager shim chose another kubectl by folder (6).
4. Your credential plugin, a bare `aws`, was found on an agent-writable `PATH` and run before consent; one joined
   file stream hid a cluster-admin binding the real command applied; paths were compared by text (8).
5. A case-insensitive temporary folder let one copied file overwrite another; the session token was on disk while a
   preview ran; `BASH_ENV` from Claude Code's environment ran agent code in your plugin (5).
6. With `~/.kube` writable (the sandbox page's own example), a poisoned discovery cache made `delete cm x` a
   Namespace delete, and the agent's program named in your kubeconfig ran; the token file had a name for a moment (3).
7. An `Edit(~/.kube/**)` allow rule grants the same write access as `allowWrite`, and both round-6 holes came back (1).
   The round-6 fixes held everywhere else.

**Lessons.**

- A hook runs the agent's text before you agree. So every program it starts, every file it reads, the cache and
  kubeconfig its clients use, every environment variable it passes and every settings rule that decides what the
  agent can write is attack surface: the agent only has to reach one of them.
- "The preview equals the real run" is only as true as every input the two runs share: the binary, the discovery
  cache, the kubeconfig and its plugin, the environment, the files. Each round found one more input that differed.
- "What can the agent write" is defined by Claude Code's settings in more places than one (`allowWrite`,
  `additionalDirectories`, `Edit` allow rules, the sandbox's temp folder, managed settings, `--add-dir`), and a hook
  that re-reads them will be one step behind.

**What would have to be true to ship it.** The agent cannot write anything the hook or the preview reads or runs
(Claude Code's settings and environment, `~/.kube`, the credential plugin and its folder, kubectl, helm,
kube-belay), and the hook can learn that from Claude Code itself instead of re-reading its settings; the sandbox is
on (without it any approved Bash command can write `~/.kube`); and the previewed run and the real run share every
input or the hook refuses. Until then, `preview` is for a person at a terminal and `serve` is the gate.

The code and its tests, with round 7's fix, are at the tag `archive/w3-hook`. What shipped from the work is the
hardening of `preview` itself ([preview.md](preview.md#what-the-command-may-be), [tested.md](tested.md#wave-3)).

### Out of scope

Being a security boundary against a malicious agent or another process of the same user; anything in the cluster;
multi-user or remote approvals; non-Kubernetes traffic; any model deciding or explaining; Windows in v0.1.

---

## 10. Deviations from the design note, and why

| Note said | v0.1 does | Why |
|---|---|---|
| `kube-leash up`, `run`, `kubeconfig`, `status`, `audit verify/tail` | `kube-belay serve`, `log`, `log verify`, `policy check`, `doctor` | Name and command set decided by the lead; `run`/`watch` come later |
| Parse URLs with `k8s.io/apiserver`'s `RequestInfoFactory` | Own parser in `internal/classify` | Avoids pulling `k8s.io/apiserver` in; the layout is small and fully table-tested |
| Rejected dry run: forward the real write so the agent sees the real error | Do not forward; return the dry run's own error | The answer is the same and nothing is sent, which is strictly safer |
| Dry run = add `dryRun=All` to the query | Also set `dryRun` inside `DeleteOptions` bodies; refuse unreadable ones | The API server ignores the query parameter when a delete has a body; found by the envtest suite |
| Re-simulate on a stale resourceVersion in v0.2 | In v0.1: re-read before forwarding, re-ask on change, and bind late grants to the resourceVersion | The task required "a write changed between approval and retry is asked again" |
| A client that disconnects removes its ask | The ask stays; a later yes becomes a one-shot grant | An agent killed by its own tool timeout retries; the person's answer should still count |
| Blast fast path for common owner chains, 10 s cache | Discovery-driven owner graph for every namespaced delete, 30 s discovery cache | One correct path is simpler; fast enough on envtest; revisit with numbers from big clusters |
| Helm: per-write asks plus an `a` key "approve the rest of this operation" | Per-write asks; a client's record reads and status-only record writes pass after a yes to the release's record read (genuine records only); each record create is asked with its decoded object and hook list (KB154); `[r]` covers new plain objects | The grant is the smallest step that removed most prompts (round 2), narrowed in rounds 3 and 4 |
| A read-only status socket in v0.1 | None | Nothing the agent can call exists in v0.1 |
| Rules LS117, LS118, LS132, LS134, LS141 in v0.2 | KB117 and KB141 shipped (rounds 3 and 2). KB118, KB132 and KB134 shipped later, narrower than the note ([rules.md](rules.md)) | — |
| `belay.yaml` "first match wins" with action `hold` (product note) | Strictest wins; actions `allow`/`ask`/`deny` | Lead's decision: order-independent rules cannot be weakened by an `allow` placed first |

## 11. Assumption register

Moved to [tested.md](tested.md) with results.
