# kube-belay

**Before your AI agent changes your Kubernetes cluster, kube-belay dry-runs the exact request on the API server, tells
you in plain words what it would break (pods behind a Service, a PVC's data, RBAC, Secrets), and waits for your key.**

It is for SREs and platform engineers who let Claude Code, Cursor or an MCP server write to a shared staging cluster,
or debug in prod, from a laptop. kube-belay is a local proxy: reads pass, Secret values stay away from the agent unless
you say yes, and every write waits in your own terminal. It talks only to your API server, sends no telemetry and
installs nothing in the cluster. No model judges anything: the explanations come from rules in code.

It is a seat belt for cooperative agents, **not a security boundary**: see [what it is not](#what-it-is-not).

Project page: [zhukovskyi.space/tools/kube-belay](https://zhukovskyi.space/tools/kube-belay/). The story behind it:
[What would my AI agent's kubectl write break?](https://zhukovskyi.space/blog/ai-agent-kubectl-what-would-break/)

<p align="center"><img src="docs/img/preview.gif" alt="A terminal: kubectl get shows a deployment and a PersistentVolumeClaim in namespace shop; kube-belay preview -- kubectl delete namespace shop reports that nothing was changed, that the delete would take 10 more objects with it, KB101 critical, KB102 the volume's data is destroyed because its reclaim policy is Delete, KB104 stops 4 pods; then kubectl get ns shop shows the namespace is still Active" width="900"></p>

From a real run ([docs/try.md](docs/try.md)): the agent asked to change a Service, and this is what you see:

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

<p align="center"><img src="docs/img/where-it-sits.svg" alt="kube-belay sits on your machine between the AI agent and the Kubernetes API server: the agent has only a session kubeconfig, kube-belay keeps your real credentials, reads pass, writes are dry-run and wait for your yes in your terminal, the agent gets the answer or a 403 that says why, and every decision goes to a hash-chained audit log" width="900"></p>

## Try it in two minutes

**Homebrew** (macOS and Linux): `brew install --cask andronaft/tap/kube-belay`. What the cask proves and what it does
not: [docs/packages.md](docs/packages.md).

**krew:** `kubectl krew install belay`, then `kubectl belay preview -- …` (in krew-index since 03.12.2026).

**The release binary** (macOS and Linux, amd64 and arm64):

```bash
V=0.5.0; A=kube-belay_${V}_darwin_arm64.tar.gz     # or linux, amd64
curl -LO https://github.com/andronaft/kube-belay/releases/download/v$V/$A
curl -LO https://github.com/andronaft/kube-belay/releases/download/v$V/checksums.txt
shasum -a 256 --ignore-missing -c checksums.txt     # Linux: sha256sum --ignore-missing -c checksums.txt
tar -xzf $A kube-belay && ./kube-belay --version
```

The macOS binary is not notarized: if you downloaded it with a browser, `xattr -d com.apple.quarantine ./kube-belay`
lets it run. How to check that a binary matches the source: [docs/verify.md](docs/verify.md). From source:
`go install github.com/andronaft/kube-belay/cmd/kube-belay@latest` (Go 1.26 or newer).

**Start with one command on your own cluster; nothing is changed.** No agent, no second terminal:

```bash
kube-belay preview -- kubectl delete namespace shop     # what goes with it: pods stopped, a volume's data destroyed
kube-belay preview -- helm upgrade web ./chart -n shop  # every write Helm would send, each dry-run and explained
```

Use it before a command you are not sure of, or as a check in a deploy pipeline with `--fail-on high` (a check, not a
gate: [docs/preview.md](docs/preview.md#before-a-deploy-in-a-pipeline)).

**With an agent on your own cluster:**

```bash
kube-belay serve --context <your context> --policy builtin                # terminal 1, yours: you approve here
export KUBECONFIG=~/.local/state/kube-belay/<context>/agent.kubeconfig    # terminal 2, the agent's (serve prints it)
kube-belay agent-rules >> CLAUDE.md                                       # or AGENTS.md: how to read kube-belay's answers
claude                                                                    # or any agent, started from this shell
```

Want to watch a day of work before you gate it? `serve --observe` lets everything through and only reports what would
have asked you, and at the end names the writes with high or critical findings ([observe mode](docs/getting-started.md#observe-mode-watch-a-real-day-of-work-first)).

**A demo with no cluster** (needs Go 1.26+ and downloads envtest's API server and kubectl once, about 100 MB):

```bash
git clone https://github.com/andronaft/kube-belay && cd kube-belay
make try     # starts a local API server with a demo namespace, runs serve here, prints what to paste in a 2nd terminal
```

The second terminal plays the agent. `make try` is a demo cluster that anything on this machine can read and write:
never put real data in it. Details: [docs/getting-started.md](docs/getting-started.md).

## What it explains today

With the built-in rules, reads pass (a single Secret's values wait for you). A write passes without a prompt only when its dry run changes nothing, when it is the agent's own dry run,
or when you gave a wider yes ([details](docs/how-it-works.md#what-passes-without-you)). Token requests and
impersonation are refused. Every other write is shown with what the rules below find:

| Group | Rules | For example |
|---|---|---|
| Deletes | KB101–KB109, KB127, KB132, KB134, KB137, KB138, KB145, KB155 | a namespace with its objects counted by kind; a PVC whose volume has reclaim policy Delete (the disk and its data go); pods stopped; a Service left with no pods; a PDB; a NetworkPolicy; a node; an Ingress; a ConfigMap, Secret or service account pods use; a custom resource |
| Workloads and traffic | KB111–KB118, KB122–KB125, KB128, KB136, KB139, KB140 | a Service's selector or ports, with pods behind it before → after; replicas to 0 or down by half; a container or a named port removed; a StatefulSet scale-down and the claims it deletes; `:latest`; limits lowered; `maxUnavailable` that covers every replica; a scale an HPA will undo |
| Exposure and cluster config | KB119–KB121, KB126, KB129, KB130, KB132, KB134, KB144 | LoadBalancer, NodePort, externalIPs, Ingress, Gateway API; an HPA's limits; `aws-auth`, `coredns` and friends; a finalizer removed; NetworkPolicy default-deny or deleted; a webhook removed or set to failurePolicy Ignore; pod-security enforce relaxed; a node cordoned or tainted; the default StorageClass |
| RBAC and pod security | KB131, KB141, KB143 | a binding to cluster-admin; a role gaining escalate, impersonate or pods/exec; privileged pods, hostPath, host namespaces; pods that run as a service account with such rights |
| Secrets | KB133, KB135, KB142 | keys named, values never shown; a write that erases a stored value; a container that can newly read a Secret |
| The dry run itself, Helm | KB151–KB154 | refused by the API server; could not be simulated; API server warnings; a Helm release record and what it tells Helm to manage and run |

The full list with severities, and the `belay.yaml` policy that turns findings into allow, ask or deny:
[docs/rules.md](docs/rules.md).

**What it does not know yet.** A write with no matching rule shows "no known risk": a change to a custom resource
(only its delete is flagged), a NetworkPolicy that is edited rather than deleted or made deny-all, a webhook's
certificate or rules, an admission policy whose rules are edited, uncordoning a node. A dry run shows what the API
server would store, not what controllers, operators or Helm hooks do next.

## What it is not

- **A seat belt for cooperative agents, not a wall.** An agent that runs as your OS user can read your other
  kubeconfigs, mint credentials with `aws`/`gcloud`/`az`, or stop kube-belay. `kube-belay doctor` lists the easy ways
  around it on your machine; for a wall, give only kube-belay's kubeconfig to an agent in a separate user, container
  or VM ([Claude Code's sandbox](docs/sandbox.md) is a partial step on macOS, not yet tried). See the
  [threat model](docs/threat-model.md) and [docs/bypasses.md](docs/bypasses.md).
- **Not RBAC, not a GitOps gate, not an admission controller.** It sees only traffic sent through it, from one machine.
- **Kubernetes only.** For shell, database and Terraform commands, other tools exist: [related work](docs/related-work.md).

## How it works

<p align="center"><img src="docs/img/one-write.svg" alt="The path of one write: the agent's request, a dry run of the same bytes with dryRun=All, the blast radius of a delete, consequences in plain words from rules in code, then belay.yaml decides allow, ask or deny; on ask the prompt appears in your terminal, y dry-runs again and forwards the same bytes, n returns a 403 with your note" width="900"></p>

<p align="center"><img src="docs/img/no-answer.svg" alt="Timeline: the write is held; after 100 seconds the agent is told the request waits for its user and stops; your yes, whenever you are back, gives a one-time pass for that exact request; the agent's retry of the same command within 15 minutes of your yes passes once, anything else is asked again" width="900"></p>

- kube-belay is a local HTTPS reverse proxy that holds your real credentials; the agent gets a session kubeconfig whose
  token works only against kube-belay.
- For each write it reads the object, replays the exact bytes with `dryRun=All`, works out a delete's blast radius
  from the live cluster, runs the rules, and lets `belay.yaml` decide allow, ask or deny.
- You approve only by a keypress in the `serve` terminal. After your yes it dry-runs again and forwards the same bytes.
- Nobody answers in 100 s (the default): the agent gets a 403 saying the request waits for you. Your later yes lets the exact same
  request through once, within 15 minutes.
- Every decision goes to a hash-chained log ([docs/log.md](docs/log.md)). More: [docs/how-it-works.md](docs/how-it-works.md).

## Works with

- **Clients:** anything that uses a kubeconfig: `kubectl`, `helm`, client-go programs. Tested with kubectl 1.34.1,
  client-go and Helm 4.3.1 ([docs/tested.md](docs/tested.md)).
- **MCP servers** that read `KUBECONFIG`, in stdio mode, with gaps, none of them tested yet.
  [Flux159/mcp-server-kubernetes](https://github.com/Flux159/mcp-server-kubernetes) prefers `KUBECONFIG_YAML`,
  `KUBECONFIG_JSON`, `K8S_SERVER` + `K8S_TOKEN` and in-cluster settings over `KUBECONFIG`: with any of them set, it
  talks to the cluster directly. [kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server) in
  in-cluster or token-exchange mode skips kube-belay. MCP tools that fetch new kubeconfigs, or run docker on the host,
  are outside it too.
- **Agents:** Claude Code (tested with Claude Haiku). Cursor and Codex-style agents are described, not tested.
  Setup and optional deny rules: [docs/agents.md](docs/agents.md).

## Status and trust

- **v0.5.0 is a pre-release**, for macOS and Linux. What is proven and how: [docs/tested.md](docs/tested.md).
- **Tested** against a real kube-apiserver with the real kubectl (envtest), `kubectl drain` with a blocking PDB
  included, and on kind in CI with a real kubelet and controllers: a GC cascade matched the listed blast radius,
  Service traffic stopped as said, an HPA clamp, an exec-credential plugin (simulated, mechanically), token Secrets,
  `attach` and `logs -f`, an aggregated API (metrics-server).
- **Not tested:** it has never run on a managed cloud cluster (EKS, GKE, AKS) or with a real cloud login plugin;
  the real-agent runs used one model; Helm hooks; Windows. More: [docs/status.md](docs/status.md).
- **Releases:** from v0.2.0 on they are built in GitHub Actions: `checksums.txt` is signed (cosign, keyless), each
  archive has build provenance and an SBOM, and a rebuild from the tag gives the same binaries. How to check a
  download: [docs/verify.md](docs/verify.md) or `make verify-release TAG=v0.5.0`. v0.1.0 was built on the author's
  machine and is not signed.

## Related

By the same author: [k8s-guardian](https://github.com/andronaft/k8s-guardian) explains manifests in CI;
kube-belay explains the exact write an agent sends to a live cluster. Other tools: [docs/related-work.md](docs/related-work.md).
First questions (why not read-only, a sandbox, `kubectl diff`): [docs/faq.md](docs/faq.md). All documentation: [docs/](docs/README.md).

Made by [Andrii Zhukovskyi](https://zhukovskyi.space/). More tools: [zhukovskyi.space/tools](https://zhukovskyi.space/tools/).

*A belayer is the climbing partner who holds the rope and catches you when you fall.*

## Contributing and licence

[CONTRIBUTING.md](CONTRIBUTING.md); development commands in [docs/development.md](docs/development.md); security
reports: [SECURITY.md](SECURITY.md). Apache-2.0, see [LICENSE](LICENSE).
