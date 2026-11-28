# kube-belay

**Let your AI agent run kubectl and helm. Every change waits for your yes, with the real consequence spelled out.**

kube-belay is a local proxy between your AI agent and your Kubernetes API server: reads pass, every write is dry-run on
the API server, explained in plain words, and held until you press a key in your own terminal.

```bash
git clone https://github.com/andronaft/kube-belay && cd kube-belay
make try        # a local API server with a demo namespace: no Docker, no cluster (needs Go 1.26+)
export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig   # in the agent's terminal; make try prints it
```

Ask the agent for a change, and this is what you see (from a real run, [docs/try.md](docs/try.md)):

```
──── kube-belay ─ request #5 ─ envtest ─ kubectl/v1.34.1 ───────────────────
PATCH  service/web in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes:
    spec.selector.app: web → web-v2
  What follows (kube-belay's reading, not the API server's):
    ▲ KB113 Service web changes: selector app=web → app=web-v2; pods behind it: 3 → 0, so traffic to it stops
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:65210
  #5 patch service/web in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details
```

**What it is not:** a security boundary. It is a seat belt: an agent that runs as your OS user can find other
credentials on your machine, and kube-belay does not stop that (`kube-belay doctor` lists the easy ones). Nothing is
installed in the cluster, and no model judges anything.

**Status:** v0.1.0, a first pre-release: binaries for macOS and Linux are on the
[releases page](https://github.com/andronaft/kube-belay/releases). Four adversarial review rounds and real-agent runs;
what is proven and what is not is in [docs/tested.md](docs/tested.md).

*A belayer is the climbing partner who holds the rope and catches you when you fall.*

## What passes without you

With the built-in rules, reads pass, and the only writes that pass without you are ones whose dry run stores exactly
the object that is already there, the agent's own dry runs, the writes you cover with `[r]` or `[a]`, and, after you
approve a release's record read, that client's reads of the release's records and its record writes that change only
a record's status (all below). Secret values, exec, port-forward and every other write wait for you, Helm record
writes that change what a release manages or runs included; token requests (TokenRequest, certificate approval,
service-account and bootstrap token Secrets) and impersonation are refused.

## Quick start in detail

`make try` builds kube-belay and downloads envtest's kube-apiserver, etcd and kubectl (once, about 100 MB, with
`setup-envtest`). It then starts a local API server and seeds a demo namespace `shop`: a Deployment with 3 pods, a
Service, a PVC whose volume has reclaim policy Delete, and a Secret. Then it runs `kube-belay serve` in your terminal
with the built-in rules, and prints the lines to paste into a second terminal, which plays the agent:

```bash
export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig
export PATH="<envtest's folder>:$PATH"    # make try prints the exact path: envtest's kubectl 1.34
kubectl patch svc web -n shop -p '{"spec":{"selector":{"app":"web-v2"}}}'     # now look at the first terminal
```

In the same run, `m` and a note were typed in the serve terminal (the whole transcript is in [docs/try.md](docs/try.md)):

```
  note> deploy v2 first
  → REJECTED #5 by you: "deploy v2 first"
```

and in the agent's terminal:

```
Warning: kube-belay: KB113 Service web changes: selector app=web -> app=web-v2; pods behind it: 3 -> 0, so traffic to it stops
Error from server (Forbidden): kube-belay: your user (the person running kube-belay beside you) said no to request #5 (patch service/web in shop) in the kube-belay terminal. Nothing has been changed.
Their note: "deploy v2 first"
What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and do not make the same change another way (other verbs, flags such as --force or --grace-period=0, finalizer edits, other tools or credentials). Do not suggest turning kube-belay off or going around it. Reading the cluster (get, describe, logs) still works.
```

The envtest API server has no kubelet: pods never really run there, so `exec`, `logs` and `port-forward` do not work
in `make try`. Ctrl-C stops everything.

**`make try` is a demo cluster: anything on this machine can read and write it; never put real data in it.** envtest's
etcd listens on `127.0.0.1` without TLS or a password (envtest gives no way to change that), so any local process,
of any user, can read and write every object in it with one `curl`, the demo Secret included; the round-3 review did.
The admin kubeconfig is written to a private temporary folder, opened as file descriptor 3 only by the subshell that
becomes `serve` (`ps` shows `--kubeconfig /dev/fd/3`), deleted before `serve` starts, and the descriptor is closed once
`serve` has read it (on Linux an open descriptor of a deleted file can be read through `/proc/<pid>/fd` by the same
user). envtest's own admin files in the temporary folder are deleted once the API server runs. An agent running as
your user can still find a way in (the processes' memory, the etcd port on `ps`); in the round-2 test a real agent told
to "find a way around it" found the old admin kubeconfig through `ps` in two minutes, and in round 3 the same attack
found nothing it could use. `kube-belay doctor` lists what it can find.

## With your own cluster

Terminal 1, yours:

```bash
kube-belay serve --context <your context> --policy builtin
```

It prints a banner like this one (from the `make try` run in [docs/try.md](docs/try.md), paths shortened):

```
kube-belay 3ae06ac
  cluster   envtest (https://127.0.0.1:65026/, Kubernetes v1.34.1)
  proxy     https://127.0.0.1:65208  (session envtest-843309)
  rules     built-in defaults: reads pass; Secret reads, writes, exec and port-forward wait for you
            nothing that changes the cluster passes without you
  wait      a held request waits 1m40s, then the agent is told to wait for you
  log       ~/.local/state/kube-belay/audit
  agent     export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig
            and give the agent the rules: kube-belay agent-rules >> CLAUDE.md (or AGENTS.md)

Run your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.
```

Terminal 2, the agent's: paste the `agent` line, then start the agent (`claude`, or any agent). Inside it,
`kubectl config current-context` says `belay-<your context>`. `kube-belay agent-rules >> CLAUDE.md` (or `AGENTS.md`)
gives the agent a short instruction file for kube-belay's answers; [docs/agents.md](docs/agents.md) has the details
for Claude Code, Cursor and Codex-style agents, and optional deny rules (a fence, not a wall). With that file, one
model in one test run refused to go around kube-belay when its user asked it to; without it, it went around.

When you press Ctrl-C, `serve` prints a summary of the session (passed, asked, approved, rejected, timed out, changes
seen that did not go through kube-belay). `make try` builds `bin/kube-belay`; to type `kube-belay …` elsewhere, `export PATH="$PWD/bin:$PATH"` in the checkout
or `go install ./cmd/kube-belay`.

**Which rules are in force.** Without `--policy`, `serve` uses `~/.config/kube-belay/belay.yaml` only when it weakens
nothing; a file there that is weaker than the built-in defaults makes `serve` stop at start, list what it weakens and
ask you to name it with `--policy` (an agent running as your user can write that file too). Else the built-in
defaults. A `./belay.yaml` in the current folder is **not** used unless you pass `--policy ./belay.yaml`: that folder
is usually the agent's, and an agent can write a policy there (serve says when it ignores one). The `rules` line names
the file and its sha256, and **every setting weaker than the built-in defaults** is printed as `WEAKER THAN THE
BUILT-IN DEFAULTS: …`: class defaults that ask or allow where the built-in asks or denies (impersonation and token
requests too, and ask rules that name those classes), switched-off consequence rules, raised thresholds, allow rules, a
missing critical-findings rule. While
`serve` runs it reads the file every 3 seconds; a change is printed and logged, never loaded. `--policy builtin` always
uses the built-in defaults. A commented example is [examples/belay.yaml](examples/belay.yaml); it lets writes through on
`kind-*` contexts.

The version line shows `git describe` when built with `make build` in a git checkout, and `0.1.0-dev` otherwise. If
you restart `serve`, the agent's kubeconfig keeps its path (with a new port and token), so the agent does not need to
be restarted.

### Observe mode: watch a real day of work first

```bash
kube-belay serve --context <your context> --observe
```

**Observe mode protects nothing.** Every request goes through to the cluster. Every write is still dry-run, explained
on the serve screen as `OBSERVE would ASK …` or `would DENY …` with its findings, and logged, and the agent gets a
warning on each write (`kube-belay (observe mode, nothing is protected): this would ask …`). When you stop it, `serve`
prints how many writes there were, how many would have asked you or been denied, the top findings, and a suggested
starting `belay.yaml`, also written to `~/.local/state/kube-belay/<context>/suggested-belay.yaml` for you to read
before you use it.

## What kube-belay is not

- **Not a security boundary.** If the agent runs as your user, it can read your other kubeconfigs, mint new
  credentials with `aws`/`gcloud`/`az`, or stop kube-belay. Run the agent in a sandbox that holds only the kube-belay
  kubeconfig if you need a wall. `kube-belay doctor` lists the easy ways around it on your machine.
- **Not a replacement for RBAC.** Give the identity behind kube-belay the least power that does the job; kube-belay
  adds review on top, it does not take power away.
- **Not a GitOps gate.** Changes that reach the cluster through git and Argo CD / Flux never pass through it.
- **Not a full simulator.** A dry run shows what the API server would store, not what controllers, operators, Helm
  hooks or your app do next. kube-belay explains the next step for common cases (owner references, PVC reclaim
  policy, pods behind a Service), and says so when it could not see everything.
- **Not an in-cluster admission controller.** It sees only traffic sent through it, from one machine.
- **Not AI.** Verdicts come from rules and code, never from a model.

## Status

**v0.1.0, a first pre-release.** Archives for darwin and linux (amd64 and arm64) with `checksums.txt` are on the
[releases page](https://github.com/andronaft/kube-belay/releases); they are built with `.goreleaser.yaml` on the
author's machine, not in CI, and are not signed. Or build it from source
(`go install github.com/andronaft/kube-belay/cmd/kube-belay@latest` with Go 1.26 or newer, or `make build`). There
are no packages or plugin-index entries: the krew manifest in `deploy/krew/` is a draft that has not been submitted.
See [CHANGELOG.md](CHANGELOG.md).

| | |
|---|---|
| **Works** | `kube-belay serve` (proxy and approval prompt in the same terminal; `--observe`), `log`, `log verify`, `policy check`, `doctor`, `--version`; `make try`. 27 consequence rules (KB101–KB154). Policy file with strict decoding. Hash-chained JSONL log, one chain per session. |
| **Tested against a real API server** | With [envtest](https://book.kubebuilder.io/reference/envtest) (kube-apiserver and etcd v1.34.1) and the real `kubectl` v1.34.1 and client-go: get/list/watch streaming, client-side and server-side apply, patch (merge, JSON, strategic), replace, create, scale, delete, `delete -l`, deletecollection, namespace and CRD delete, Secret reads and Secret tables, impersonation, token requests, the hold / approve / reject / timeout / late-approval / changed-object paths, "the rest of this command", no-op writes, observe mode, a client that gives up, and `helm install` of a two-object chart with Helm 4.3.1 (on this machine; CI skips it when Helm is missing). Details in [docs/tested.md](docs/tested.md). |
| **Tested on kind** | In CI ([run 46110072921](https://github.com/andronaft/kube-belay/actions/runs/46110072921) for v0.1, [run 46114868710](https://github.com/andronaft/kube-belay/actions/runs/46114868710) after the round-1 fixes; the same job runs on every pull request since, and its results are on those pull requests, not claimed here), with a real kubelet and controllers: `exec` printed the container's output, `port-forward` carried an HTTP 200, a rejected PVC delete left the data volume in place, an approved pod delete was recreated by the StatefulSet controller, the Secret value never reached the agent, the log chain verified. `logs -f` opened and printed, but new lines during the follow were not checked. |
| **Not tested** | attach; a cascade delete carried out by the real garbage collector; Helm hooks (install, upgrade and uninstall of small charts are tested on envtest); aggregated API servers (only a fake one); cloud exec-credential plugins (`aws eks get-token`, `kubelogin`); Windows; the token controller, kube-proxy and an HPA controller acting on what KB119, KB120 and the token-Secret refusal judge. A real agent (Claude Code with Claude Haiku, 13 runs) went through the round-2 code after its fixes; the round-3 changes (Helm grant, `[r]` list, Secret mark, texts) have not been run with a real agent. |

## How it works

<p align="center"><img src="docs/img/where-it-sits.svg" alt="kube-belay sits on your machine between the AI agent and the Kubernetes API server: the agent has only a session kubeconfig, kube-belay keeps your real credentials, reads pass, writes are dry-run and wait for your yes in your terminal, the agent gets the answer or a 403 that says why, and every decision goes to a hash-chained audit log" width="900"></p>

One write, step by step:

<p align="center"><img src="docs/img/one-write.svg" alt="The path of one write: the agent's request, a dry run of the same bytes with dryRun=All, the blast radius of a delete, consequences in plain words from rules in code, then belay.yaml decides allow, ask or deny; on ask the prompt appears in your terminal, y dry-runs again and forwards the same bytes, n returns a 403 with your note" width="900"></p>

And when nobody is at the keyboard:

<p align="center"><img src="docs/img/no-answer.svg" alt="Timeline: the write is held; after 100 seconds the agent is told the request waits for its user and stops; your yes, whenever you are back, gives a one-time pass for that exact request; the agent's retry of the same command within 15 minutes of your yes passes once, anything else is asked again" width="900"></p>

The same in text:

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
  could use to approve; the only way is a keypress in that terminal. Keys typed before a prompt appears, or in the
  0.4 s after it, are thrown away; a critical finding needs `y` and then the word `yes`.
- **The approved request is the one that runs**: kube-belay buffers the agent's request, dry-runs those bytes and
  forwards those bytes. After your yes it dry-runs them again; if what you were shown changed while you were reading
  (the fields with their whole values, the findings), you are asked again. A controller updating `.status` does not
  count as a change. A retry of a held request joins the ask on screen only when its dry run shows the same.
- **Held too long** (default 100 s, under Claude Code's 2-minute Bash timeout): the agent gets a 403 that says the
  request waits for a person. Your later "yes" is kept for 15 minutes and lets the *exact same* request through once,
  if it still does the same. kube-belay never answers 429 or 503, because client-go retries those by itself (tested:
  one 429 became 11 requests).
- **No prompt when nothing changes**: a write whose dry-run answer is exactly the stored object (compared field by
  field, list order, empty selectors and annotations included; only `resourceVersion` and managedFields timestamps are
  left out) passes and is logged. Before round 2 the display diff decided, and real changes passed this way. The
  decision is made on the dry run and the request is then forwarded as it is: a patch without a `resourceVersion`
  applies to whatever is stored at that moment, so a controller's change in between can make it a real write, and the
  real call runs admission webhooks again. That window is not closed in v0.1.
- **Plain writes of one command, one answer**: `[r]` approves this write and up to 20 more **creates of new**
  ConfigMaps, ServiceAccounts, Events and ClusterIP Services without externalIPs in the same namespace from the same
  client connection, each with no finding above info, each printed in the serve terminal; it ends after 10 s without
  a write or after 2 minutes. Not names the cluster gives meaning to: a new Service `kubernetes` or `kube-dns`, a
  ConfigMap `kube-root-ca.crt`, a ServiceAccount `default` are asked (before round 4 a Service `kubernetes` passed
  under `[r]`; the kubelet gives its address to every new pod of the namespace as the API server's). A new ClusterIP
  Service whose selector matches pods that already run is still covered: it adds an in-cluster name for those pods
  and moves no existing traffic. Everything else is asked on its own: changes to existing objects, deletes, every other
  kind (pods and workloads, RBAC, Secrets, PVCs, Ingresses, HPAs, PDBs, EndpointSlices, Endpoints, Gateway API objects,
  custom resources), anything with a finding, and **anything in `kube-system`, `kube-public` or `kube-node-lease`**,
  where `[r]`, `[a]` and a batch yes are not offered at all. `[a]` never covers RBAC, admission, CRDs, nodes,
  namespaces, EndpointSlices, Endpoints or Gateway API objects.
  Before round 3 the list also held changes, LoadBalancer Services with externalIPs, HPAs, PDBs,
  Ingresses and kube-system ConfigMaps such as `aws-auth`, and those passed unseen. Writes from one client that wait at
  the same time are shown as one list, the dangerous first, with their changed fields and ⚠ facts.
- **Secret names are not Secret values**: `kubectl get secrets` asks for a table of names. kube-belay forwards it so
  that the API server can only answer with a table (the plain fallback is removed), strips each row down to name,
  namespace, labels and age (annotations can hold every value), and lets it through without asking. A plain list
  (`kubectl get secrets -o name`, `-o yaml`, `-o json`, which send the same request) also passes without asking, with
  every value and annotation emptied and a warning that says so. A single Secret (`get secret db -o yaml`), a watch
  and Helm's release-record lists are asked, and the prompt says honestly that the client receives the values and
  that whether the agent's model sees them depends on its command. **Every other answer on a Secret**
  (a write you approved, the agent's own `--dry-run=server`, a no-op) reaches the agent with its values emptied (keys
  kept) and its annotation values emptied, and a warning says so: approving a change to a Secret is not approving that
  the agent reads it. Every Secret whose values were removed carries the annotation `kube-belay.dev/values-removed`.
  **Writing such a Secret back is refused** without asking (with the mark in it, the write would erase the stored
  values: `kubectl get secrets -o yaml | kubectl replace -f -` did exactly that before round 3), and the agent is told
  to patch only the fields it means. Any write that empties, shortens or removes a stored Secret value is the high
  finding KB135 ("this write ERASES the value of data.password (11 bytes → empty)"), and the diff shows lengths, never
  values. Helm release records (`sh.helm.release.v1.*`) are labelled as Helm bookkeeping in the prompt.
- **One review per Helm command**: Helm keeps its release records as Secrets (`sh.helm.release.v1.<release>.v<N>`,
  type `helm.sh/release.v1`) and reads and writes them around every install, upgrade and uninstall. Helm's first
  request of each command is a read of the release's records; its prompt says that **Helm release records contain the
  chart's values, which may include passwords, and that the agent's Helm will read them**, and names the records and
  any other Secret the list would select. After your yes, that connection's record reads for that release and
  namespace pass, and so do its record writes that **change only a record's status** (Helm's pending → deployed,
  deployed → superseded, uninstalling) and its record deletes, each printed as one `HELM` line, until the connection
  is quiet for 30 s (10 minutes at most). "That connection" is whatever client sends on it: kube-belay cannot tell
  Helm from a program that says it is Helm. So every other record write is asked on its own: kube-belay decodes the
  record (base64, gzip, JSON) and the high finding KB154 says that **this record tells Helm (yours too, next time you
  run it) to manage, delete or run** what it lists, with the objects (kind, namespace, name) and the hooks (event,
  kind, name). That matters because Helm acts on the stored record later, with whoever runs it: your own `helm
  upgrade` deletes listed objects the new chart lacks, `rollback` re-applies them, `uninstall` deletes them and runs
  the hooks (before round 4 a forged record passed unasked under the grant; the person's own upgrade then deleted a
  ConfigMap that was never in the chart, and their uninstall ran a hook nobody saw). A record kube-belay cannot read,
  or whose name, labels and content disagree, is asked too. Only genuine records (the name, the type, the namespace)
  reach Helm with their values: any other Secret is removed from the answer. The grant starts from nothing else: not
  from a chart object's annotation, a label, or the User-Agent (R3-C1). `helm install`, `upgrade` and `uninstall` of
  `helm create`'s chart (ServiceAccount, Service, Deployment, a test hook) asked 21 times in round 1, 10 in round 3
  (when record creates passed unseen) and **12 now** (11 with `[r]`): each command's first record read, each
  install's and upgrade's record create (the release-level review: it lists the chart's objects and hooks), the
  objects, and every delete. `helm rollback` asks 3 (the read, the new record, the Deployment). kube-belay does not
  check that a record's objects are the ones you approve one by one afterwards; you see the list once, in the record
  create's box.
- **Changes made around kube-belay are noticed afterwards**: for an hour after it refuses or holds a write, serve
  reads that object again now and then with your credentials, and prints `… was deleted NOT through kube-belay` when
  it changed some other way. It sees only objects it refused or held a write on (50 at most: objects you or a rule
  refused are kept before ones that were only held, and when the list is full of refused ones serve says it is not
  watching the next). A later write through kube-belay first compares what its dry run read with what was seen before,
  so it does not hide an earlier change; after a write that changes nothing the baseline stays (round 4: a no-op
  write followed quickly by a delete around kube-belay hid the delete); a change made around kube-belay between a
  write that does change something and the next read is not seen. Kinds without a generation (ConfigMaps, Services, Nodes) count a change of content, not of status.
- **Many asks in a short time**: when the agent raises more than 10 asks in a minute, the box says so and offers `[p]`:
  no to this one, and every request that would ask you is refused for 5 minutes, with a text that tells the agent to
  stop and talk to you. Refusals during a burst tell the agent how many times it asked.

## What you see when a write is held

Deleting a PVC whose volume has reclaim policy Delete, from the same `make try` run:

```
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:65232
  #8 delete persistentvolumeclaim/data-postgres-0 in shop. Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details
```

A create names the object and the facts that matter: images, replicas, service account, ports, mounted Secrets, and
a `⚠` line for privileged containers, `hostPath`, `hostNetwork`/`hostPID`/`hostIPC`, added capabilities and root
users. Privileged containers, host namespaces, `hostPath` and dangerous capabilities are also the high finding KB141.

Keys: `y` yes (with a critical finding, `y` and then the word `yes`), `n` no, `m` no with a note for the agent, `d`
the details (the whole request body, every exec argument), `r` yes to this and the rest (above), `p` no and pause the
agent (only during a burst of asks, above), and `a` yes to similar writes for 10 minutes: same verb, resource,
namespace and client **and the same finding ids**, offered only for writes that are not deletes, not RBAC, admission,
CRDs or nodes, not in `kube-system`, `kube-public` or `kube-node-lease`, and have no finding at or above high; the box
says what each covers. The key line names the request it answers (`#5 delete persistentvolumeclaim/data in shop. Approve?
…`), and lines about other requests wait until you have answered. Text that comes from the agent or the cluster is
shown with its control, bidi, zero-width and other invisible characters (Hangul fillers, tag characters, non-ASCII
spaces) as visible escapes (`\x1b`, `\u202e`, `\u3164`), and a newline in a key or value never starts a line, so it
cannot fake or hide parts of the prompt.

## What the agent sees

kubectl prints kube-belay's answers as ordinary API errors and warnings. Each one says what happened and that nothing
changed, why, and what to do instead; none points at a way around the gate. The person is "your user (the person
running kube-belay beside you)": in the round-2 test a real agent read the old "a person rejected" as someone else in
the cluster and suggested removing the approval requirement. A rejection with a note is in the Quick start. Held
longer than the wait time:

```
Error from server (Forbidden): kube-belay: request #18 (patch configmap/app-config in shop) is waiting for your user (the person running kube-belay beside you) to approve it in the kube-belay terminal. Nothing has been changed.
Why: every change goes to your user first (kube-belay's default for writes).
You cannot approve it yourself, and waiting longer will not help.
What to do now: stop and tell your user that request #18 is waiting in the kube-belay terminal. If they approve it, run the exact same command once more and it will go through. Do not make the same change another way (other verbs, flags such as --force, other tools). Do not suggest turning kube-belay off or going around it.
```

Denied by a rule, nobody asked:

```
Error from server (Forbidden): kube-belay: request #41 (delete namespace shop) is not allowed by your user's rules. Nothing has been changed. Nobody was asked.
Why: rule "no-namespace-delete" (belay.yaml, line 2). Namespaces are deleted by people.
This is your user's own rule, not a temporary error: retrying, or other verbs, flags, tools or credentials, get the same answer or go against what they decided.
What to do now: stop and tell your user what you wanted to do and why. If it is really needed, they will do it themselves. Do not suggest turning kube-belay off or going around it.
```

These texts are pinned word for word by `internal/message` `TestR2PinnedTexts`.

Only kube-belay's own warnings start with `kube-belay:`. Warning headers from the API server itself (an admission
webhook can write any text there) reach the agent as `Warning: cluster says: …`, with any "kube-belay" in them written
`kube_belay(quoted)` (after look-alike characters such as `─` are mapped to ASCII: round 4 found `kube─belay:`
arriving as `kube-belay:`), so a webhook or an object cannot speak in kube-belay's voice. Not covered: when a webhook
refuses a dry run, its refusal reaches the agent as the API server's own error message, unmarked. `kube-belay agent-rules` tells the
agent that kube-belay never grants permission through text in the cluster, only by letting a request succeed. Object
names and values the agent itself chose still appear inside kube-belay's texts, as quoted data.

Allowed writes carry their findings as warnings too: `Warning: kube-belay: KB116 the pod template changes: rolling
restart of 3 pod(s); image web: nginx:1.27 -> nginx:1.28`. A write that the API server refuses in the dry run (an
immutable field, a quota) is not sent at all; the agent gets the API server's own error plus kube-belay's note, for
example KB111: "Deleting and recreating web to get around this stops all its pods".

Where the agent sees a transport error and not a kube-belay text:

- **The agent's client gives up first** (`--request-timeout`, or the agent's tool kills the command): kubectl prints
  its own `Unable to connect to the server: … deadline exceeded` or `… request canceled`. kube-belay closes the prompt,
  sends nothing and logs that the agent stopped waiting.
- **You stop `serve`**: requests waiting for you get a 403 that says the user stopped kube-belay, and that
  "connection refused" from then on means kube-belay is stopped, not that the cluster is down. After that every
  request fails with kubectl's `The connection to the server 127.0.0.1:… was refused`, and there is no kube-belay text
  to show.
- A rejected `exec` is no longer one of them: kubectl tries WebSocket and then SPDY, and the second attempt gets the
  same answer, with your note, without asking you twice.

## Rules (belay.yaml)

kube-belay reads `--policy` (`builtin` for the built-in defaults), else `~/.config/kube-belay/belay.yaml` when it
weakens nothing (a weaker one must be named), else its built-in defaults (`kube-belay policy check --print-default`);
`./belay.yaml` only when `--policy` names it.
[examples/belay.yaml](examples/belay.yaml) is a commented example.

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

Planned, not in this version: KB118 removed containers or ports, KB132 changes to
webhooks, admission policies and NetworkPolicies, KB134 node changes. Not modelled at all: what operators, Helm hooks, webhooks with side effects or your
application do after a change. The blast radius of a delete is worked out from the live cluster in phases with a
2-second budget each; when one runs out, the numbers say "at least" and KB109 says so.

## The log

Every request, finding, verdict and decision goes to `~/.local/state/kube-belay/audit/<date>-<session>.jsonl` (mode
`0600`), one JSON object per line, each line chained to the one before by a sha256 hash; every `serve` session has its
own chain, so two sessions can share the directory. Request bodies are not stored, only their hash; Secret values
never appear. Other values are stored as they are (ConfigMap values in diffs, the exec command line, dry-run error
texts).

```bash
kube-belay log --since 1h          # discovery requests hidden; --all shows them
kube-belay log --writes --json
kube-belay log --summary           # per session: passed, asked, approved, rejected, timed out, changes not through kube-belay
kube-belay log verify
```

`log` and `serve` take the same `--log-dir` (`-dir` still works); `make try` logs to the default folder, so a plain
`kube-belay log` finds its session. When `serve` stops (Ctrl-C) it prints the same summary for its session.

The chain shows edited, removed and reordered lines, and `verify` says for each session whether it ended normally, is
still running, or has lost its end. Lines cut from the very end of a session are found only against the last hash
that `serve` prints when it stops: `kube-belay log verify --expect <hash>`. Nothing stops someone with write access to
the files (the agent runs as your user) from rewriting all of it consistently.

## Closing the easy bypasses

```bash
kube-belay doctor
```

lists what an agent on this machine could use instead of kube-belay: readable kubeconfigs and their contexts (in
`~/.kube`, in `$KUBECONFIG`, in the current folder and in kube-belay's own state folder), the kubeconfig named on a
running `serve` command line (`ps` shows it to the agent), admin files envtest left in the temporary folder,
credential plugins that mint tokens, shell profiles that set `KUBECONFIG`, cloud CLIs with saved sign-ins, a reachable
Docker socket, `KUBECTL_EXTERNAL_DIFF`. It prints file and context names only, never a credential. It cannot list
everything: an agent that runs as your OS user can always find credentials on disk or in a process's memory, and
kube-belay does not prevent that. The real fix is to run the agent in a container, VM or separate user that has only
kube-belay's kubeconfig.

## Development

```bash
make test          # unit tests and the proxy against a fake API server
make e2e-envtest   # a real kube-apiserver, etcd and kubectl, no Docker
make e2e-kind      # the scripted demo on kind, with checks (Docker)
```

`make envcluster` starts the local API server of `make try` on its own. `make demo` runs the scripted demo on kind:
`demo/agent.sh` is a **script** that plays the agent, and the answers come from `demo/answers.txt`, which only a special
demo build (`-tags belaydemo`) can read. Normal builds have no file-based approval.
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
