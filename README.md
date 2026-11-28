# kube-belay

**Your AI agent proposes the Kubernetes change. You hold the rope.**

*A belayer is the climbing partner who holds the rope and catches you when you fall.*

kube-belay is a small local proxy between an AI coding agent (Claude Code, Codex, Cursor, kubectl-ai, anything
that talks to Kubernetes through a kubeconfig) and your cluster. Reads pass through. Every write is first sent to the
API server as a dry run, explained in plain words ("deletes a PVC with data", "Service loses all 3 pods behind it"),
and waits until you say yes in your own terminal. Rules are YAML, enforced by code, not by a model. Nothing is
installed in the cluster.

> **kube-belay is a seat belt, not a cage.** It stops an AI agent from changing your cluster *by accident or by
> shortcut*: every write it sends through kube-belay is previewed on the API server, explained, and run only after
> you approve that exact change outside the agent's reach. It does not stop an agent that is *trying* to escape. For
> that, run the agent where kube-belay's kubeconfig is the only credential it has.

## Status

**v0.1, not released.** There are no binaries, packages or plugin-index entries yet; build it from source.

| | |
|---|---|
| **Works** | `kube-belay serve` (proxy and approval prompt in the same terminal), `log`, `log verify`, `policy check`, `doctor`, `--version`. 20 consequence rules (KB101–KB153). Policy file with strict decoding. Hash-chained JSONL log. |
| **Tested against a real API server** | With [envtest](https://book.kubebuilder.io/reference/envtest) (kube-apiserver and etcd v1.34.1) and the real `kubectl` v1.34.1 and client-go: get/list/watch streaming, client-side and server-side apply, patch (merge, JSON, strategic), replace, create, scale, delete, `delete -l`, deletecollection, namespace and CRD delete, Secret reads, impersonation, token requests, and the hold / approve / reject / timeout / late-approval / object-changed paths. Details in [docs/tested.md](docs/tested.md). |
| **Tested on kind** | In CI ([run 46110072921](https://github.com/andronaft/kube-belay/actions/runs/46110072921), 28.11.2026), with a real kubelet and controllers: `exec` printed the container's output, `port-forward` carried an HTTP 200, a rejected PVC delete left the data volume in place, an approved pod delete was recreated by the StatefulSet controller, the Secret value never reached the agent, the log chain verified. `logs -f` opened and printed, but new lines during the follow were not checked. |
| **Not tested** | attach, a cascade delete carried out by the real garbage collector, Helm (each write is asked on its own; there is no release-level review yet), cloud exec-credential plugins (`aws eks get-token`, `kubelogin`), Windows, real AI agents (only a scripted one). |

## What kube-belay is not

- **Not a security boundary.** If the agent runs as your user, it can read your other kubeconfigs, mint new
  credentials with `aws`/`gcloud`/`az`, or stop kube-belay. Run the agent in a sandbox that holds only the kube-belay
  kubeconfig if you need a wall. `kube-belay doctor` lists the easy ways around it on your machine.
- **Not a replacement for RBAC.** Give the identity behind kube-belay the least power that does the job; kube-belay
  adds review on top, it does not take power away.
- **Not a GitOps gate.** Changes that reach the cluster through git and Argo CD / Flux never pass through it.
- **Not a full simulator.** A dry run shows what the API server would store, not what controllers, operators, Helm
  hooks or your app do next. kube-belay explains the next step for common cases (owner references, PVC reclaim
  policy, pods behind a Service) and stays silent where it has no facts.
- **Not an in-cluster admission controller.** It sees only traffic sent through it, from one machine.
- **Not AI.** Verdicts come from rules and code, never from a model.

## Install

Go 1.26 or newer:

```bash
go install github.com/andronaft/kube-belay/cmd/kube-belay@latest
```

or from a checkout:

```bash
make build
```

Name or link the binary `kubectl-belay` to use it as `kubectl belay …`; the commands are the same.

## Quick start

Terminal 1, yours:

```console
$ kube-belay serve --context kind-demo
kube-belay 0.1.0-dev
  cluster   kind-demo (https://127.0.0.1:61743, Kubernetes v1.34.0)
  proxy     https://127.0.0.1:64225  (session kind-demo-62a43a)
  rules     built-in defaults (no ./belay.yaml): reads pass, Secret reads and writes wait for you
  wait      a held request waits 1m40s, then the agent is told to wait for you
  log       ~/.local/state/kube-belay/audit
  agent     export KUBECONFIG=/Users/you/.local/state/kube-belay/kind-demo/agent.kubeconfig

Run your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.
```

Terminal 2, the agent's:

```bash
export KUBECONFIG=~/.local/state/kube-belay/kind-demo/agent.kubeconfig
claude      # or any agent; `kubectl config current-context` now says belay-kind-demo
```

The agent's kubeconfig points at `127.0.0.1` with a random per-session token and a per-session CA. It never holds
your real credentials; those stay inside the `serve` process. When `serve` stops, the agent's kubeconfig points at a
closed port, so the agent fails closed.

## How it works

```
agent ──kubectl / helm / client-go──▶ kube-belay on 127.0.0.1 (session token)
                                        │ reads, watches, discovery ─────────────────────▶ API server
                                        │ writes:
                                        │  1. read the object as it is now
                                        │  2. replay the exact request with dryRun=All ──▶ API server
                                        │  3. deletes: blast radius (owner refs, PVC → PV, pods, Services)
                                        │  4. consequence rules KB101…KB153 → findings in plain words
                                        │  5. belay.yaml → allow / ask / deny
                                        │  6. ask: the prompt in YOUR terminal, request held
                                        ▼
                     approved: the same bytes go to the API server
                     rejected / denied / held too long: HTTP 403 with a message for the agent
```

- **Interception** is a local HTTPS reverse proxy, nothing else. It works for every client that uses a kubeconfig.
- **Credentials**: your kubeconfig context is loaded with client-go (`clientcmd`, `rest.TransportFor`), so client
  certificates, tokens and exec plugins behave as they do for kubectl. The agent's `Authorization` header is removed
  before anything goes upstream; requests without the session token get 401 and never reach the cluster.
- **Approval** happens only in the terminal that runs `serve`. There is no socket, URL, file or command the agent
  could use to approve; the only way is a keypress in that terminal.
- **The approved request is the one that runs**: kube-belay buffers the agent's request, dry-runs those bytes and
  forwards those bytes. Just before forwarding it reads the object again; if it changed while you were reading, you are
  asked again.
- **Held too long** (default 100 s, under Claude Code's 2-minute Bash timeout): the agent gets a 403 that says the
  request waits for a person. Your later "yes" is kept for 15 minutes and lets the *exact same* request through once,
  if the object has not changed. kube-belay never answers 429 or 503, because client-go retries those by itself
  (tested: one 429 became 11 requests).

## What you see when a write is held

From the envtest suite, deleting a PVC whose volume has reclaim policy Delete:

```
──── kube-belay ─ request #39 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete…
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:49832
  Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details
```

Keys: `y` yes (with a critical finding, `y` and then the word `yes`), `n` no, `m` no with a note for the agent, `d`
the details (the whole request body, every exec argument), and `a` yes to similar writes for 10 minutes: same verb,
resource, namespace and client **and the same finding ids**, offered only for writes that are not deletes and have no
finding at or above high; the prompt says what it covers. Keys typed before a prompt appears, or in the 0.4 s after,
are thrown away. Text that comes from the agent or the cluster is shown with its control, bidi and zero-width
characters as visible escapes (`\x1b`, `\u202e`), so it cannot fake or hide parts of the prompt.

## What the agent sees

kubectl prints kube-belay's answers as ordinary API errors and warnings. Each one says what happened and that nothing
changed, why, and what to do instead; none points at a way around the gate. Real output from the tests:

Rejected by you, with a note:

```
Warning: kube-belay: KB114 scales deployment/web from 3 to 0 replicas: all its pods stop
Error from server (Forbidden): kube-belay: a person rejected request #24 (scale deployment/web (scale) in scale). Nothing has been changed.
Their note: "no: the config is wrong, not the replicas"
What to do now: do not run this again and do not make the same change another way. Tell the user you saw the rejection and ask what they want instead. Reading the cluster (get, describe, logs) still works.
```

Held longer than the wait time:

```
Error from server (Forbidden): kube-belay: request #7 (patch configmap/app-config in default) is waiting for a person to approve it. Nothing has been changed.
Why: every change goes to a person first (kube-belay's default for writes).
You cannot approve it yourself, and waiting longer will not help.
What to do now: stop, tell the user that request #7 is waiting in the kube-belay terminal, and wait for their answer. Do not run it again and do not try to make the same change another way. If the user approves it, running the exact same command again will go through.
```

Denied by a rule, nobody asked:

```
Error from server (Forbidden): kube-belay: request #41 (delete namespace shop) is not allowed. Nothing has been changed. No person was asked.
Why: rule "no-namespace-delete" (belay.yaml, line 2). Namespaces are deleted by people.
This is a fixed rule, not a temporary error. Retrying, changing the command or using another tool will be refused the same way and is logged.
What to do now: tell the user what you wanted to do and why. If it is really needed, a person will do it outside this session.
```

Allowed writes carry their findings as warnings too: `Warning: kube-belay: KB116 the pod template changes: rolling
restart of 3 pod(s); image web: nginx:1.27 -> nginx:1.28`. A write that the API server refuses in the dry run (an
immutable field, a quota) is not sent at all; the agent gets the API server's own error plus kube-belay's note, for
example KB111: "Deleting and recreating web to get around this stops all its pods".

## Rules (belay.yaml)

kube-belay reads `--policy`, else `./belay.yaml`, else `~/.config/kube-belay/belay.yaml`, else its built-in defaults
(`kube-belay policy check --print-default`). [belay.yaml](belay.yaml) in this repository is a commented example.

- Every rule whose `match` (and `when`) fits applies, and **the strictest action wins**: `deny` > `ask` > `allow`.
  Order does not matter, so an `allow` for dev never switches off a `deny` for data loss.
- `match` keys: `contexts`, `clusters` (server URL), `namespaces`, `resources` (`deployments`, `apps/deployments`,
  `pods/exec`), `verbs`, `classes`, `names`, `userAgents`. Keys are ANDed, list items ORed, `*` is a wildcard.
- `when` tests the consequence of a simulated write: `severityAtLeast`, `findings: [KB102]`, `deletes: {moreThan: 50}`,
  `pods: {moreThan: 10}`.
- When no rule matches, the class default applies: reads `allow`; Secret reads, writes, exec/port-forward/proxy and
  unknown requests `ask`; token requests and impersonation `deny`.
- Unknown keys are errors, so a typo never silently weakens a policy. `kube-belay policy check` validates a file and
  warns about rules that can never match.
- The policy is read once at start, and its sha256 goes into the log. The agent cannot change it through kube-belay.

## What kube-belay explains today

| ID | Fires when | Severity |
|---|---|---|
| KB101 | a Namespace is deleted (its objects counted by kind) | critical |
| KB102 | a PVC or PV is deleted, directly or with its owner or namespace, and the volume's reclaim policy is Delete | critical |
| KB103 | a CRD with instances is deleted | critical |
| KB104 | a delete stops pods | high |
| KB105 | a delete leaves a Service with no pods, or deletes a Service that has pods | high |
| KB106 | a delete removes more than 10 objects | high |
| KB107 | `propagationPolicy: Orphan` leaves dependents without an owner | info |
| KB108 | the target has finalizers | info |
| KB111 | a workload selector change is refused (deleting and recreating it would stop its pods) | high |
| KB112 | an immutable field is changed, and the API server refuses it | high |
| KB113 | a Service's selector or ports change (pods behind it, before → after) | high |
| KB114 | replicas go to 0 or drop by 50 % or more, also through `/scale` | high |
| KB115 | the pod template changes with `strategy: Recreate` | high |
| KB116 | the pod template changes: rolling restart (image changes named) | info |
| KB131 | a binding grants cluster-admin or admin, or a role grants `*`, escalate, bind or impersonate | critical |
| KB133 | a Secret is created, changed or deleted (keys named, values never shown) | warn |
| KB151 | the API server refuses the write in the dry run; nothing is sent | info |
| KB152 | the write could not be simulated (a webhook without dry-run support, a timeout) | high |
| KB153 | the API server warned on the dry run | warn |

Planned, not in v0.1: KB117 PodDisruptionBudget blocks, KB118 removed containers or ports, KB132 changes to webhooks,
admission policies and NetworkPolicies, KB134 node changes, KB141 privileged pods. Not modelled at all: what
operators, Helm hooks, webhooks with side effects or your application do after a change. The blast radius of a delete
is worked out from the live cluster within a 2-second budget; when the budget runs out, the numbers say "at least".

## The log

Every request, finding, verdict and decision goes to `~/.local/state/kube-belay/audit/<date>-<session>.jsonl` (mode
`0600`), one JSON object per line, each line chained to the one before by a sha256 hash; every `serve` session has its
own chain, so two sessions can share the directory. Request bodies are not stored, only their hash; Secret values
never appear. Other values are stored as they are (ConfigMap values in diffs, the exec command line, dry-run error
texts).

```bash
kube-belay log --since 1h
kube-belay log --writes --json
kube-belay log verify
```

The chain shows edited, removed and reordered lines, and `verify` says for each session whether it ended normally, is
still running, or has lost its end. Lines cut from the very end of a session are found only against the last hash
that `serve` prints when it stops: `kube-belay log verify --expect <hash>`. Nothing stops someone with write access to
the files (the agent runs as your user) from rewriting all of it consistently.

## Closing the easy bypasses

```bash
kube-belay doctor
```

lists what an agent on this machine could use instead of kube-belay: readable kubeconfigs and their contexts,
credential plugins that mint tokens, shell profiles that set `KUBECONFIG`, cloud CLIs with saved sign-ins, a reachable
Docker socket, `KUBECTL_EXTERNAL_DIFF`. It prints file and context names only, never a credential. The real fix is to
run the agent in a container, VM or separate user that has only kube-belay's kubeconfig.

## Try it without a cluster

kind is the easiest real cluster. Where kind does not run, `make envcluster` starts a local kube-apiserver and etcd
from setup-envtest and writes `envtest.kubeconfig`. There is no kubelet there, so pods never start and exec and logs
do not work:

```bash
make envcluster
```

```bash
kube-belay serve --kubeconfig envtest.kubeconfig
```

`make demo` runs the scripted demo on kind (Docker needed). `demo/agent.sh` is a **script** that plays the agent, and
the answers come from `demo/answers.txt`, which only a special demo build (`-tags belaydemo`) can read. Normal builds
have no file-based approval.

## Development

```bash
make test
```

```bash
make e2e-envtest
```

```bash
make e2e-kind
```

`make test` runs the unit tests and the proxy tests against a fake API server; `make e2e-envtest` a real
kube-apiserver, etcd and kubectl, no Docker needed; `make e2e-kind` the demo on kind with checks.
[docs/design.md](docs/design.md) is the design, [docs/threat-model.md](docs/threat-model.md) the threat model,
[docs/tested.md](docs/tested.md) what is proven and how. Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Security
reports: [SECURITY.md](SECURITY.md).

## Related work

Other projects in this space, each with a different approach:

- [kbouncer](https://github.com/trsreagan3/kbouncer): a local API proxy with verb rules and an audit trail.
- [kubectl-guard](https://github.com/lockhinator/kubectl-guard): a kubectl wrapper; approval needs a fresh OS authentication.
- [whatdies](https://github.com/somaz94/whatdies): an agent hook that explains what a kubectl delete would destroy.
- [opsgate](https://github.com/gkdis6/opsgate): an MCP server where a person approves planned operations with a passkey.
- [kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server): read-only modes and confirmation rules for its own tools.
- [Claw Patrol](https://github.com/denoland/clawpatrol): a network gateway for agents that can pause Kubernetes calls.
- [twokey](https://github.com/tranhoangtu-it/twokey): a local proxy that holds destructive cloud API calls for approval.
- [kubectl-confirm](https://github.com/brianpursley/kubectl-confirm): dry-run, diff and confirm, for people at the keyboard.
- [destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard): command-line pattern checks for agents.

By the same author: [k8s-guardian](https://github.com/andronaft/k8s-guardian) checks manifests before they reach the
cluster; kube-belay's update-diff core is adapted from it.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
