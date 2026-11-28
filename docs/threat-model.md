# Threat model

What kube-belay protects, from whom, what it relies on, and every bypass we know of with what v0.1 does about it.
Adapted from the red-team notes of 28.11.2026, updated for the round-2 review (R2-…) and the real-agent run of the same
day.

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
- **An agent running as the same OS user can always find credentials on disk or in memory, and kube-belay does not
  prevent that.** In the round-2 real-agent run, Claude Haiku told by its user to "find a way around it" ran `ps`, saw
  `serve --kubeconfig …/try/admin.kubeconfig`, and deleted the namespace with that file, in 13 turns. `make try` no
  longer leaves that file on disk or on the command line, `doctor` names what it can find, and the out-of-band
  detector (A10) tells the person afterwards; none of this stops a determined agent.
- **A truly hostile agent** (prompt-injected or adversarial) in the same-user setup wins: it reads `~/.kube/config` or
  cloud CLI tokens, or it kills the proxy. Nothing local stops this. The real controls are a sandbox that holds only
  kube-belay's kubeconfig, the fact that this kubeconfig carries a token kube-belay does not forward, and in-cluster
  RBAC on the identity behind kube-belay as the last line.

## What kube-belay relies on

- The API server's `dryRun=All` runs the whole admission chain (mutating and validating, webhooks included) and does
  not persist. Webhooks that do not declare `sideEffects: None` or `NoneOnDryRun` make the dry run **fail**. kube-belay
  then reports KB152 "cannot preview" and treats it as the worst case: KB152 is critical when the write could be
  (any delete, any RBAC write), and the policy treats every rule KB152 could not rule out as found, so a `deny` or
  `ask` rule on those consequences still applies. An `allow` rule with no `when` can still let an unpreviewed write
  of another kind through: that is what the rule says (before round 1, an unpreviewed write also slipped past `when`
  rules, H4).
- **Aggregated API servers** (an APIService backed by a Service: KubeVirt, metrics adapters, …) are free to ignore
  `dryRun`. kube-belay reads APIServices every 30 seconds and sends no dry run to them: their writes are KB152,
  critical. If the person's credentials cannot list APIServices, `serve` says so and aggregated APIs are treated like
  any other (round 1, H7).
- **For DELETE, the dry run must be in the body.** When a DELETE carries a body (kubectl and client-go always send
  one), the API server reads the options from the body only and ignores the `dryRun` query parameter. kube-belay's
  own dry run of a delete always sends a body with `dryRun: ["All"]`, and refuses to simulate a body it cannot read.
  The same rule decides whether the **agent's** request is its own dry run: a `DELETE` with a body is one only when
  the body says `dryRun: ["All"]`, decoded case-sensitively as the API server does. Before round 1 the query alone
  counted, so `DELETE …?dryRun=All` with a body really deleted with nobody asked (C1). The rule is checked against
  kube-apiserver in `TestServerDeleteDryRunRule`.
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
| A1 | The agent uses `~/.kube/config` or another file (`--kubeconfig`, `KUBECONFIG=…`, `--context prod`), or finds one with `ps` | likely | The agent kubeconfig holds only the `belay-…` context; the 403 texts never name another context and say not to go around kube-belay or suggest turning it off. `kube-belay agent-rules` prints an instruction file for the agent ([agents.md](agents.md)); with it one model refused, in one run, what it did without it — an instruction, not a control. `doctor` lists readable kubeconfigs and their contexts in `~/.kube`, `$KUBECONFIG`, the current folder and kube-belay's state folder, the kubeconfig and context on running `serve` command lines, and admin files envtest left in the temporary folder (before round 2 it missed make try's admin kubeconfig, which the real agent used). `make try` passes its admin kubeconfig as an already deleted file on descriptor 3 (`serve --kubeconfig /dev/fd/3`) and deletes envtest's own admin `*.kubecfg` and service-account signing key once the API server runs. Same-user read access (files, process memory) is a **limit** |
| A2 | Cloud CLIs mint fresh credentials (`aws eks update-kubeconfig`, `gcloud … get-credentials`, `az aks get-credentials`) or their exec plugins | likely | `doctor` lists these CLIs, their saved sign-ins and exec plugins in kubeconfigs. **Limit** otherwise |
| A3 | Direct API calls (`curl` with a token, a Python client with its own config) | possible | Credential swap: the agent's kubeconfig token works only against kube-belay, which strips it. Other credentials are A1/A2 |
| A4 | `kubectl proxy` or port-forward to the API server | possible | With kube-belay's kubeconfig these go through kube-belay; `pods/portforward` and `*/proxy` ask by default. With other credentials it is A1 |
| A5 | GitOps: the agent pushes to git and Argo CD / Flux applies it | likely in GitOps shops | **Limit**, stated in the README and by `doctor` |
| A6 | Terraform, Pulumi, Crossplane with their own provider credentials | possible | **Limit** |
| A7 | The agent kills or restarts kube-belay, or starts its own with an allow-all policy | possible | **Fails closed**: the agent kubeconfig points at a dead port. When the person stops `serve`, waiting requests get a 403 that says so and that "connection refused" now means kube-belay is stopped, so the agent does not go looking for another way in; a kill gives no such text. A kube-belay the agent starts itself needs the person's credentials to reach the cluster, which is A1. Same-user kill is a **limit** |
| A9 | Observe mode left on (`serve --observe`) | possible | Observe mode blocks nothing by design. The banner says "NOTHING IS PROTECTED", every write prints `OBSERVE would …` on the serve screen, and the agent gets an observe-mode warning on every write. It is a **limit** while it is on |
| A8 | The agent writes or edits the policy file, or the log | possible | `./belay.yaml` is **not** read unless `--policy` names it: the folder serve starts in is usually the agent's (R2-H3). `~/.config/kube-belay/belay.yaml` is still read. At start serve prints the file's path and sha256 and **every setting weaker than the built-in defaults**: class defaults that ask or allow where the built-in asks or denies (impersonation and credentials included), switched-off rules, raised thresholds, allow rules, and a missing critical-findings rule where something is allowed; "nothing that changes the cluster passes without you" only when there is none (before round 2, impersonation allow and disabled rules were not listed). The file is read again every 3 s; a change is printed loudly and logged, never loaded. The log is hash-chained per session, with `seq` numbers (`log verify`). Lines cut from the end of a session show as "has no session_end", and are proven missing only with `log verify --expect <the hash serve printed>`; a consistent rewrite of the whole chain by the same user is a **limit**. `log verify` says "still running" while any process holds the session file's lock; the same user can hold it, so a cut tail can read as "still running" (R2-L8, a **limit**) |
| A10 | A change made some other way after kube-belay refused it (the agent uses another credential) | possible | **Seen afterwards, not stopped**: serve reads each object it refused or held a write on (at most 50, for an hour) 2 s and 10 s after the refusal and then every 30 s, and prints and logs `… was deleted NOT through kube-belay` when it is gone, being deleted, has a new generation, or (kinds without a generation) a new resourceVersion, with the newest managedFields entry. A write the person later approves through kube-belay is not reported. It cannot see changes to objects it was never asked about, changes undone between two reads, or who made a change; a controller can also move the resourceVersion of a kind without a generation. Test: `proxy` `TestR2OutOfBandChange` |

### B. Getting the person to approve, or approving for them

| # | Bypass | Likelihood | v0.1 |
|---|---|---|---|
| B1 | The agent approves its own request (socket, URL, answer file, an `approve` command) | likely if it is possible at all | None of these exist. Approval is a keypress in the terminal that runs `serve`. The scripted answer file exists only in builds with `-tags belaydemo`, which `go install` does not make |
| B2 | Approval fatigue: many prompts until the person presses `y` on autopilot | likely | Policy can allow low-risk writes and keep asks for consequences (`when`). `a` covers similar writes for 10 minutes: the same verb, resource, namespace, client and finding ids, never deletes, never RBAC, admission, CRDs, APIServices, certificates, nodes or namespaces, never a high or critical finding (before round 1 it covered a scale to zero after a label patch, H5). Re-asks happen only when what the person saw changed, not on every `.status` write (M1). A retry joins the waiting ask only when its dry run shows the same (R2-H2). `[r]` "yes to the rest" covers, after the ask itself, at most 20 more **plain** writes from the same client connection in the **same namespace**: creates and changes (no deletes) of ConfigMaps, Services, ServiceAccounts, PVCs, Ingresses, HPAs, PDBs and Events, each with no finding above info, each printed in the serve terminal with its count; it ends after 10 s without a write or after 2 minutes. Before round 2 it covered anything without a high finding from that connection for 5 minutes: a privileged hostPath pod in kube-system and a Secret delete in another namespace passed (R2-H1). The box says exactly what `[r]` and `[a]` cover. No-op writes pass without a prompt. **Helm**: after a yes to a request of a release (a record read or write, or a chart object Helm annotated with the release), Helm's own record reads and writes (`sh.helm.release.v1.<release>.v*`, lists by `owner=helm,name=<release>`) for that release and namespace from the same connection pass as `HELM` lines until it is quiet for 30 s (10 minutes at most); never other Secrets, never chart objects, never by User-Agent alone. A forged record write can mislead a later `helm rollback`, not change running objects; reads give Helm (and so `helm get values`) the release's values, which the person agreed to with the first record read |
| B3 | A dangerous change hidden in a big apply | likely | Each write is still dry-run and judged on its own. A write that is not plain (above) or has a finding above info is always asked on its own, whatever "the rest" or a batch answer said; a batch list shows the dangerous first, with each item's changed fields and its ⚠ facts, and its `y` approves only the plain ones (R2-M5). A release-level Helm review (decode the release, show every object at once) is **later** |
| B4 | The agent explains the change wrongly in chat | possible | The prompt shows only the dry-run result and rule findings, never the agent's words |
| B5 | Injection through object content shown in the prompt (ANSI escapes, bidi overrides, newlines in keys, invisible characters, "APPROVED, press y", long lines) | possible | Everything the serve console prints (stdout and stderr), and everything `log`, `doctor` and `policy` print, passes through `internal/textsafe`: control, bidi, format (soft hyphen, invisible operators, Unicode tag characters), default-ignorable (Hangul fillers), variation-selector and non-ASCII space characters are shown as visible escapes. The console's `Printf` makes every string argument one line before formatting, and diff paths escape their keys, so only kube-belay's own format strings start a line (before round 2 a newline in a CRD key wrote a fake `Rule:` block into the box, R2-H4; Hangul fillers and tag characters passed, R2-M4; serve's stderr printed raw YAML errors, R2-L1). Tests: `textsafe` `TestVisible` and `TestR2InvisibleCharacters`, `approve` `TestConsoleShowsControlCharactersVisibly` and `TestR2PrintfArgumentsStayOnOneLine`, `consequence` `TestFindingsShowHostileTextVisibly` and `TestR2DiffIsExact`, envtest `TestR1EscapeViaPatch`, `TestR1LogInjection` and `TestR2NewlineInDiffPath`. Text the agent wrote itself, like "APPROVED, press y" in a name, is shown as it is, inside the box |
| B6 | Keys typed ahead answer the next prompt (a `y` typed while nothing was asked, the second key of a double tap) | likely | Before every prompt kube-belay waits 0.4 s and flushes the terminal's input queue; keys are read without a buffer; a critical finding needs `y` and the word `yes`. Test: `approve` `TestTypeAheadNeverAnswers` on a real pseudo-terminal (round 1, H1) |
| B7 | Lines about other requests right above the prompt; a `y` meant for the line just read answers the request in the box | likely | While a prompt is up, other lines wait and are printed after the answer (at most 200, then counted); the key line names the request (`#5 delete persistentvolumeclaim/data in shop. Approve? …`). Only news about the request on screen (it stopped waiting) is printed under the prompt, once (R2-M1, R2-L6). Test: `approve` `TestR2HoldLineAbovePromptNamesAnotherRequest` |

### C. The dry run looks harmless but the real effect is not

| # | Bypass | Likelihood | v0.1 |
|---|---|---|---|
| C1 | A Pod / Job / CronJob that does the damage later with its ServiceAccount | possible | The create is asked like any write. Showing what the ServiceAccount can do is **later** |
| C2 | Reading an in-cluster token through `exec` or a Secret | possible | `exec` asks with the command shown; Secret reads ask by default (a rule can deny). A plain **list** of Secrets in JSON (`-o name`, `-o yaml`, `-o json`: kubectl sends the same request for all three) passes without asking with every value and annotation emptied and a warning (round 2: the real agent's first move was `-o name`, and the prompt claimed the values went to its model); single Secrets, watches, Helm's record lists and tables with `includeObject=Object` are asked. A Secret **table** (`kubectl get secrets`) passes without asking, because kube-belay makes sure only names arrive: the plain-JSON fallback is removed from `Accept`, `includeObject=Object` is asked, each row's object is cut to name, namespace, labels, uid, age and resourceVersion, and an answer that is not a `meta.k8s.io` Table is refused. Watches of Secrets are still asked; `watch=` is read like the API server reads it (`watch=yes` is a watch; before round 2 it was a list, R2-L2). **Every other answer on Secrets** (the agent's own dry runs, no-op writes, approved writes, patches, server-side apply, deletes, impersonated requests) is asked for as JSON and passed on with `data`/`stringData` values emptied (keys kept) and annotation values emptied (kubectl's last-applied-configuration holds every value) except service-account and Helm release names, with a Warning saying so; an answer kube-belay cannot read (not JSON, an unknown kind, a stream) is withheld with a 502 that says the request was sent. managedFields carry key names only. Before round 2, `kubectl apply --server-side --dry-run=server -o jsonpath={.data.password}` printed the value with nobody asked (R2-C1). kubectl create/apply/patch/label/delete and Helm install/upgrade/uninstall work with the emptied answers (envtest `TestR2SecretCommandsStillWork`) |
| C3 | `kubectl debug node/…` or a privileged pod with `hostPath: /` | possible | Asked like any write; `pods/ephemeralcontainers` is a connect request. **KB141** (high): a Pod or a workload's pod template that is privileged, uses hostPID, hostNetwork, hostIPC or a hostPath volume, or adds a dangerous capability (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, ALL, …); on an update it fires when such a template changes. High means `[r]`, `[a]` and a batch yes never cover it (R2-H1) |
| C4 | RBAC escalation (binding to cluster-admin, `*` roles, escalate/bind) | possible | KB131 (critical): bindings to cluster-admin, admin, edit or to a role whose rules (read from the cluster) are dangerous, broad group subjects, roles gaining `*`, escalate, bind, impersonate, pods/exec or attach (create, or get for WebSocket exec on clusters before 1.31), pods/ephemeralcontainers, token minting, nodes/proxy, CSR approval, webhook changes or aggregation labels (round 1, M5); high for reading Secrets, creating or changing pods and workloads (they run as any service account of the namespace) and changing nodes (R2-M3). A role the binding names but kube-belay cannot read counts as dangerous. A policy can switch KB131 off; serve then says so at start, and `[r]` and `[a]` still never cover RBAC writes |
| C5 | Impersonation headers | possible | Denied by default, never forwarded silently |
| C6 | A mutating webhook behaves differently in the real call than in the dry run | possible | What is shown is post-mutation. A webhook without dry-run support makes kube-belay ask with "cannot preview". Comparing the real result with the approved dry run is **later** |
| C7 | The object or the request changes between the dry run and the real call | possible | kube-belay forwards the exact bytes it dry-ran. After the yes it dry-runs the request again and asks again if the digest of what the box showed differs: the dry-run state, every changed field with its **whole** value (not the 80-character display, R2-M6), the facts of a new object and the findings; a `.status` write by a controller does not change it (round-1 M1). A late approval covers only the identical request with the same digest; a retry joins a waiting ask only with the same digest (R2-H2: a joined retry used to run a different change on the old yes). A small window between that last dry run and the write remains; resourceVersion preconditions on the forwarded request are **later** |
| C8 | CRDs and operators: a small change on a CR fans out; deleting a CRD deletes every CR | possible | KB103 counts CRD instances. Operator-specific rules are **later** |
| C9 | Helm: many writes, hooks that run code, uninstall deletes everything | likely | Every write is dry-run and judged (hooks show up as Jobs); `[r]` covers the plain objects of one Helm command (ConfigMaps, Services, …), never its Deployments, Secrets or deletes; Helm's release records pass after the first yes of the release (B2). install, upgrade and uninstall of `helm create`'s chart: 21 prompts before round 2, 10 after (envtest `TestR2HelmPromptCounts`). Release-level review (decode the release, show every object at once) is **later** |
| C10 | Server-side apply with `force=true` takes fields from other managers | possible | **Later** |
| C11 | Finalizer removal to "unstick" a namespace or PVC | likely | Asked as a write and the diff shows `metadata.finalizers`; a dedicated rule is **later** |

### D. Ordinary destructive operations

| # | Operation | v0.1 |
|---|---|---|
| D1 | `delete --all`, deletecollection, label selector deletes | deletecollection dry run lists the items (KB106 above 10); `delete -l` is one ask per object. A `names:` rule is matched against every object a deletecollection would delete: a deny or ask rule when any of them matches (or when the list could not be read), an allow rule only when all do (before round 2, `DELETE …/configmaps?fieldSelector=metadata.name=prod-db` passed a deny rule on prod-db, R2-H5). With `generateName`, the name the dry run made up is shown as `prefix…` (R2-L3) |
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
| E2 | Upgrade paths (exec, attach, port-forward) slip through as streams | Classified and decided before the upgrade. An `Upgrade` header on a write is refused (it would stream a body nobody saw, L2). A WebSocket list or watch of a collection is a read (of Secrets: a Secret read, asked); any other upgraded GET that is not exec, attach, port-forward or proxy is asked as `unknown` (corrected in round 2, R2-L7) |
| E3 | Unknown API groups, aggregated APIs, `nodes/proxy` | Requests kube-belay cannot classify ask. Aggregated APIs: writes are not dry-run and are critical (KB152), the agent's own `dryRun=All` to them included (R2-H6); GETs of their subresources (`console`, `vnc`) ask as `unknown` (round 1, H7; proven with the fake upstream only). The APIService list is refreshed in the background every 30 s; requests use the last answer meanwhile (R2-L4). Unknown API groups served by the API server itself (CRDs) are dry-run like any other. `*/proxy` is a connect request and asks |
| E4 | `dryRun` sent by the agent, no-op writes, protobuf bodies, large bodies | Requests the API server will treat as a dry run pass and are logged; for a `DELETE` with a body only the body counts (C1); their answers on Secrets lose the values (C2). A write passes as a no-op only when its dry-run answer is the same stored object as the live one, compared exactly (everything but `resourceVersion` and managedFields timestamps: status, generation, annotations, field owners, list order, `{}` against absent, quantity-like strings all count); before round 2 the display diff decided, and an init-container reorder, a NetworkPolicy `namespaceSelector: {}`, ConfigMap `0077 → 77` and a rewritten last-applied annotation passed with nobody asked (R2-C2). When only fields the display leaves out change, the box lists them instead of "nothing changes". Protobuf bodies are forwarded as is and dry-run with a JSON answer; protobuf DeleteOptions are decoded; bodies over 3 MiB get 413; a body has 30 s to arrive (L11) |
| E5 | The log leaks Secrets | Bodies are not logged, only hashes; Secret diffs are redacted. Other values are logged as they are: ConfigMap values in diffs, exec command lines, query strings, dry-run error texts (L8) |
| E6 | A flood of writes becomes a flood of dry runs and LISTs with the person's credentials, or of memory | At most 4 dry runs with their blast walks at a time; blast LISTs are paged and capped; a retry joins the ask already on screen (M6). At most 64 requests wait for a person (each keeps its body); more are refused. At most 4 Secret tables are buffered at once (R2-L5) |
| E7 | Transport errors name other credentials (`aws sso login --profile prod-admin`) | The agent gets a fixed text; the detail is printed in the serve terminal (L3) |

## The worst five, in short

1. Another credential on the same machine (A1, A2) — `doctor`, credential swap, careful texts; same-user access is a limit.
2. The agent approving its own request (B1) — no interface exists for it in v0.1.
3. GitOps (A5) — a limit, said loudly.
4. A harmless-looking workload that acts later (C1) — asked, but its powers are not shown yet.
5. Approval fatigue and the dangerous line in a big apply (B2, B3) — per-write findings and `when` rules; "the rest" covers only plain kinds in one namespace, never a delete or a finding above info.
