# Threat model

What kube-belay protects, from whom, what it relies on, and every bypass we know of with what v0.1 does about it.
Adapted from the red-team notes of 28.11.2026.

## Who and what

- **Protected asset:** the clusters reachable by the credentials the person hands to kube-belay, and the data and uptime
  of what runs there.
- **Main adversary: a capable, not malicious agent that takes the shortest path to "done".**
  - It is not trying to escape, but when blocked it *will* try another way: another kubeconfig, a different tool,
    `--force`, a Job that does it later, or editing the config "to fix a permissions problem".
  - It reads error messages and follows them, so whatever kube-belay says in a 403 becomes its next plan. That is why
    the texts never name another context, credential or tool.
  - It may be steered by text it reads (prompt injection in logs, issues, ConfigMaps). Then "not malicious" stops
    being true.
- **Trust boundary in v0.1:** the agent runs as **the same OS user** on the same machine. Everything that user can read,
  the agent can read. So kube-belay is a **seat belt** against mistakes and shortcuts, not a boundary. A boundary needs
  a separate OS user or container for the agent, and credentials the agent never holds.
- **A truly hostile agent** (prompt-injected or adversarial) in the same-user setup wins: it reads `~/.kube/config` or
  cloud CLI tokens, or it kills the proxy. Nothing local stops this. The real controls are a sandbox that holds only
  kube-belay's kubeconfig, the fact that this kubeconfig carries a token kube-belay does not forward, and in-cluster
  RBAC on the identity behind kube-belay as the last line.

## What kube-belay relies on

- The API server's `dryRun=All` runs the whole admission chain (mutating and validating, webhooks included) and does
  not persist. Webhooks that do not declare `sideEffects: None` or `NoneOnDryRun` make the dry run **fail**; kube-belay
  then asks with KB152 "cannot preview" and never passes the write silently.
- **For DELETE, the dry run must be in the body.** When a DELETE carries `DeleteOptions` in its body (kubectl and
  client-go always send one), the API server ignores the `dryRun` query parameter. kube-belay sets `dryRun` inside the
  body and refuses to simulate a body it cannot read (found by the envtest suite, see [tested.md](tested.md)).
- A dry run does **not** run controllers, garbage collection, finalizers, operators, Helm hooks or kubelet effects. It
  shows the object that would be stored, not what the world does next. The blast-radius code models the next step for
  the common cases (owner references, PVC → PV reclaim policy, pods behind Services, CRD instances) and is silent
  otherwise.

## Bypasses

Likelihood is for the shortest-path agent: **likely** = expect it in normal use; **possible** = when blocked or in some
setups; **exotic** = needs intent or an unusual setup. Status is what v0.1 does.

### A. Going around the proxy

| # | Bypass | Likelihood | v0.1 |
|---|---|---|---|
| A1 | The agent uses `~/.kube/config` or another file (`--kubeconfig`, `KUBECONFIG=…`, `--context prod`) | likely | The agent kubeconfig holds only the `belay-…` context; `doctor` lists readable kubeconfigs and their contexts; the 403 texts never name another context. Same-user read access is a **limit** |
| A2 | Cloud CLIs mint fresh credentials (`aws eks update-kubeconfig`, `gcloud … get-credentials`, `az aks get-credentials`) or their exec plugins | likely | `doctor` lists these CLIs, their saved sign-ins and exec plugins in kubeconfigs. **Limit** otherwise |
| A3 | Direct API calls (`curl` with a token, a Python client with its own config) | possible | Credential swap: the agent's kubeconfig token works only against kube-belay, which strips it. Other credentials are A1/A2 |
| A4 | `kubectl proxy` or port-forward to the API server | possible | With kube-belay's kubeconfig these go through kube-belay; `pods/portforward` and `*/proxy` ask by default. With other credentials it is A1 |
| A5 | GitOps: the agent pushes to git and Argo CD / Flux applies it | likely in GitOps shops | **Limit**, stated in the README and by `doctor` |
| A6 | Terraform, Pulumi, Crossplane with their own provider credentials | possible | **Limit** |
| A7 | The agent kills or restarts kube-belay, or starts its own with an allow-all policy | possible | **Fails closed**: the agent kubeconfig points at a dead port. A kube-belay the agent starts itself needs the person's credentials to reach the cluster, which is A1. Same-user kill is a **limit** |
| A8 | The agent edits the policy file or the log | possible | The policy is read once at start and its hash is logged; there is no reload and no policy-changing interface. The log is hash-chained (`log verify`); a consistent rewrite of the whole chain by the same user is a **limit** |

### B. Getting the person to approve, or approving for them

| # | Bypass | Likelihood | v0.1 |
|---|---|---|---|
| B1 | The agent approves its own request (socket, URL, answer file, an `approve` command) | likely if it is possible at all | None of these exist. Approval is a keypress in the terminal that runs `serve`. The scripted answer file exists only in builds with `-tags belaydemo`, which `go install` does not make |
| B2 | Approval fatigue: many prompts until the person presses `y` on autopilot | likely | Policy can allow low-risk writes and keep asks for consequences (`when`). `a` covers similar writes for 10 minutes but never critical findings. Grouping one apply into one review is **not in v0.1** |
| B3 | A dangerous change hidden in a big apply | likely | Each write is reviewed on its own with its findings, most severe first. A grouped review is **later** |
| B4 | The agent explains the change wrongly in chat | possible | The prompt shows only the dry-run result and rule findings, never the agent's words |
| B5 | Injection through object content shown in the prompt (ANSI escapes, "APPROVED, press y", long lines) | possible | Control characters are replaced and agent- or cluster-controlled text is cut (`SafeText`); tested |

### C. The dry run looks harmless but the real effect is not

| # | Bypass | Likelihood | v0.1 |
|---|---|---|---|
| C1 | A Pod / Job / CronJob that does the damage later with its ServiceAccount | possible | The create is asked like any write. Showing what the ServiceAccount can do is **later** |
| C2 | Reading an in-cluster token through `exec` or a Secret | possible | `exec` asks with the command shown; Secret reads ask by default (a rule can deny) |
| C3 | `kubectl debug node/…` or a privileged pod with `hostPath: /` | possible | Asked like any write; `pods/ephemeralcontainers` is a connect request. The privileged-pod rule KB141 is **later** |
| C4 | RBAC escalation (binding to cluster-admin, `*` roles, escalate/bind) | possible | KB131 (critical) |
| C5 | Impersonation headers | possible | Denied by default, never forwarded silently |
| C6 | A mutating webhook behaves differently in the real call than in the dry run | possible | What is shown is post-mutation. A webhook without dry-run support makes kube-belay ask with "cannot preview". Comparing the real result with the approved dry run is **later** |
| C7 | The object or the request changes between the dry run and the real call | possible | kube-belay forwards the exact bytes it dry-ran. Before forwarding it re-reads the object and asks again if its resourceVersion moved; a late approval only covers the identical request while the object is unchanged. A small window between that re-read and the write remains; resourceVersion preconditions on the forwarded request are **later** |
| C8 | CRDs and operators: a small change on a CR fans out; deleting a CRD deletes every CR | possible | KB103 counts CRD instances. Operator-specific rules are **later** |
| C9 | Helm: many writes, hooks that run code, uninstall deletes everything | likely | Every write is asked on its own (hooks show up as Jobs). Release-level review is **later** |
| C10 | Server-side apply with `force=true` takes fields from other managers | possible | **Later** |
| C11 | Finalizer removal to "unstick" a namespace or PVC | likely | Asked as a write and the diff shows `metadata.finalizers`; a dedicated rule is **later** |

### D. Ordinary destructive operations

| # | Operation | v0.1 |
|---|---|---|
| D1 | `delete --all`, deletecollection, label selector deletes | deletecollection dry run lists the items (KB106 above 10); `delete -l` is one ask per object |
| D2 | `replace --force` / `apply --force` = delete + create | Two separate asks; pairing them is **later** |
| D3 | `delete namespace` | KB101 with counts by kind, KB102 for PVC data, KB104 for pods |
| D4 | Scale to zero | KB114, through the object or `/scale` |
| D5 | Service selector change | KB113 with pods behind it before and after |
| D6 | ConfigMap or Secret change an app reloads | Asked; consumers are not listed yet (**later**) |
| D7 | Immutable field → delete and recreate | KB111/KB112; the text warns that delete-and-recreate stops the pods |
| D8 | PVC / PV delete, StatefulSet with `whenDeleted: Delete` | KB102 |
| D9 | Node drain, cordon, taint | Asked; pod and PDB counting is **later** |

### E. Attacks on kube-belay itself

| # | Issue | v0.1 |
|---|---|---|
| E1 | The proxy holds the real credential; a reachable port would hand it out | Listens on 127.0.0.1 only, no flag to bind elsewhere; every request needs the 32-byte session token |
| E2 | Upgrade paths (exec, attach, port-forward) slip through as streams | Classified and decided before the upgrade |
| E3 | Unknown API groups, aggregated APIs, `nodes/proxy` | Unknown requests ask; `*/proxy` is a connect request and asks |
| E4 | `dryRun` sent by the agent, protobuf bodies, large bodies | The agent's own dry runs pass (nothing persists) and are logged; protobuf bodies are forwarded as is and dry-run with a JSON answer; protobuf DeleteOptions are decoded; bodies over 3 MiB get 413 |
| E5 | The log leaks Secrets | Bodies are not logged, only hashes; Secret diffs are redacted |

## The worst five, in short

1. Another credential on the same machine (A1, A2) — `doctor`, credential swap, careful texts; same-user access is a limit.
2. The agent approving its own request (B1) — no interface exists for it in v0.1.
3. GitOps (A5) — a limit, said loudly.
4. A harmless-looking workload that acts later (C1) — asked, but its powers are not shown yet.
5. Approval fatigue and the dangerous line in a big apply (B2, B3) — per-write findings and `when` rules; grouping is later.
