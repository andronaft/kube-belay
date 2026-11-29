# Changelog

## Unreleased

Wave 2: prompts that say something new, and one command to see what kube-belay says. Not released; `main` only.

### New

- `kube-belay hook claude-code`: a PreToolUse hook for Claude Code's Bash tool. For one plain kubectl command that
  writes, or `helm uninstall` / `helm rollback`, it runs `preview` (dry run only) and answers "ask" with the top findings, so they show in
  Claude Code's own permission prompt. It never answers "allow". A command with any shell metacharacter, a wrapper or
  a path is not looked at and nothing is run ("did not look"); reads cost no run; URLs, `-k`, flags that write files
  and a client inside the project folder are refused; on its own timeout or an error it asks. `--print-settings`
  prints the settings block (exec form, `onFailure: "block"`, matcher `Bash|PowerShell`). It sees only command text:
  an addition to the proxy, not a gate. Review round 1 found seven holes, all fixed before release (F1 below; zsh
  `=word` expansion; `-h` read as help when it was a file name; agent text echoed by the API server; a failed client
  read as "no write"; editors; children of the client that outlived the hook). Review round 2 found three more:
`--` as a flag's value moved the subcommand (also in `preview`), and a chart the agent wrote read local files and
the kubeconfig into the reason and fetched a host. So the hook renders no chart (`helm install`/`upgrade` ask "did not
preview" and name `kube-belay preview`), refuses kubectl's file-reading flags, keeps `-f` inside the command's
folder, and does not preview a kubectl or Helm of another version than the flag table's. Review round 3 (the
path agreement held under fuzzing) found six more, fixed: `-f` is read by the hook through the command's folder only
(no comma, no `..`, no symlink out, one hard link, not from `/` or the home folder) and handed to the client on its
standard input; the client is looked up once and that file is checked and run (no script, no shim, nothing others
can write); its cache stays out of your home; the version probe keeps its limit; cluster and command text in the
reason is quoted and defused. Review round 4 found eight more, fixed: your kubeconfig's exec credential plugin,
which runs before consent, is checked like the client, pinned and run in an empty folder with a clean PATH, and only
your current context is previewed; `-f` files are copied into a private folder and read by kubectl one stream per
file, as the real command reads them; paths are compared by device and inode; FIFOs, limits, signals and look-alike
characters are handled. Review round 5 found five more, fixed: the copy never overwrites and refuses names that
differ only by letter case; the session token is not on disk (the client gets it from kube-belay through an
inherited descriptor); the client, the version probe and your credential plugin get an allowlisted environment, and
the hook refuses when Claude Code's environment injects a library or sets something the real command would use and
the preview would not; your plugin runs under a supervisor that kills it with the hook; agent words in refusals are
quoted. Review round 6 found three more, fixed: the folders Claude Code's settings let the agent write
(`allowWrite`, `additionalDirectories`) now count as the agent's, so a kubeconfig, credential plugin, kubectl's
discovery cache or kube-belay there refuses the preview; the token travels through a pipe, never a file. Meant as an
opt-in addition.
  [docs/claude-code-hook.md](docs/claude-code-hook.md).
- **`preview` checks that the subcommand it previews is the one that runs** (review of the hook, round 1, F1,
  critical; `preview` had the hole since wave 2): an unknown flag in front of the subcommand moved it, and
  `kubectl --helm-command apply kustomize kz --enable-helm --helm-command=./evil` ran the agent's program. Now the
  subcommand comes first (only `-n`, `--namespace` and the context flag, with a plain value, may come before it), a subcommand with children names a built-in one, and every flag must be in a table of
  kubectl 1.34's and Helm 4.3's flags with whether it takes a value (measured on the binaries; unknown flags are
  refused). Another flag in front of the subcommand (`kubectl -A get pods`) is now refused: put it after. Also refused: `--edit`,
  `apply edit-last-applied`, `create token`, `--cache-dir`, `--profile*`, Helm `--output-dir` and
  `--dependency-update`. The client gets a `PATH` of its own folder and the system folders, no `KUBECTL_*`,
  `EDITOR` or `VISUAL`, and runs in its own process group. Requests kube-belay refuses (exec, attach, proxy, an
  upgrade) are listed (`refusedRequests`) and count for `--fail-on`; a client that fails before any write says
  kube-belay does not know what the command would do. KB151 quotes the API server's message as its words. Since
  the hook's review round 2: `--` is no flag's value and a bare `--` only ends the flags of `kubectl run` and `create
  deployment|job|cronjob`; `create -f`/`apply -f` take no other word; `--enable-dns` is refused; the client's `PATH`
  is the system folders only; a client of another version than the table's gets a WARNING line. Since round 3:
  the client's discovery cache goes to the preview's own folder (`KUBECACHEDIR`), not `~/.kube/cache`.
- `kube-belay preview -- kubectl|helm …` runs the command against your cluster and changes nothing: reads pass, every
  write is dry-run on the API server, explained, and answered with the dry run's result, so Helm and a multi-object
  apply show every write. Nothing leaves kube-belay without `dryRun=All` (a guard on every transport applies the API
  server's own rule); flags and environment variables that point the client elsewhere are refused or dropped;
  `-o json`, `--fail-on`. [docs/preview.md](docs/preview.md).
- `serve --notify`: a desktop notification for every prompt (macOS `osascript`, Linux `notify-send`).
- Ten consequence rules for writes that had "no known risk": KB122 StatefulSet scale-down (the pods that stop, the
  claims its controller deletes), KB123 image tag `latest` or none, KB124 resources removed or a memory limit lowered,
  KB125 `maxUnavailable: 100%`, KB126 a finalizer removed, KB127 a PodDisruptionBudget deleted, KB128 replicas set by
  hand under an autoscaler, KB129 a NetworkPolicy that denies everything, KB130 the default StorageClass, KB155 a
  delete of a custom resource. [docs/rules.md](docs/rules.md).

### Changed

- **KB102 (data loss, critical) fires in three more cases**: a StatefulSet scale-down with `whenScaled: Delete` (on
  kind, scale 3 → 2 destroyed a volume and the prompt said "no known risk"); a write that stops the last pod a claim
  already being deleted was waiting for; removing the last finalizer of such a claim.
- **`[a]` ("yes to similar for 10 minutes") is removed.** A yes covers the request it answers. `[r]` stays for now.
- **KB154**: a Helm release record that follows a stored revision is compared with it. The same objects and hooks is
  info and passes on the release grant, so an ordinary `helm upgrade` asks once less (11 prompts for install, upgrade
  and uninstall of `helm create`'s chart, 12 before). An added object, an added or changed hook, a changed RBAC
  object or a pod spec that newly reaches its node stays high. Known limit: other changes in the manifests' text of a
  forged revision are not seen; a `helm rollback` to it would apply them.
- With the new rules, some writes that had no finding now have one at high, so `[r]` and the Helm grant do not cover
  them, and a policy rule with `severityAtLeast: high` now matches them.

## v0.2.0 (2026-11-28)

Wave 1: fixes for noise a simulated working hour found, a release pipeline in CI, said-vs-did scenarios on kind, and a
short README. None of the fixes lets a write through without a prompt that was asked before. Each fix has a regression
test ([docs/tested.md](docs/tested.md), "Wave 1 fix pack").

### Fixes

- An approved `kubectl scale` is no longer reported as "changed NOT through kube-belay" (nor in the session summary).
  A write to a subresource is not compared with the object's baseline, so a change made around kube-belay just before
  an approved scale is not seen either.
- `kubectl drain`: evictions are named `evict` and explained as the delete of that pod (KB104 and the rest of the
  delete blast; which controller starts a new pod); `[a]` and `[r]` are not offered. An eviction a
  PodDisruptionBudget does not allow is answered with a 403 that names the budget, without asking, and drain stops;
  it was "could not preview" (KB152) and asked again every 5 s. kube-belay still never answers 429.
- A server-side apply that creates an object is named `create (server-side apply)`, not `PATCH`.
- `serve` counts reads instead of printing one line per read; `--show-reads` prints them. The log has every read.
- The `serve` banner no longer says "nothing that changes the cluster passes without you", which no-op writes, the
  agent's own dry runs, `[r]`, `[a]` and the Helm release grant made untrue. It says "a write that changes something
  waits for you, unless your [r], [a] or Helm yes covers it". With `--observe` it says neither that nor a hold time.
- After many asks in a minute the agent is no longer told how many times it asked or to stop sending requests; the
  person still sees the count and `[p]`.
- Tests: `test/envtest` removes its temporary folder (it held the test API server's admin kubeconfig).

### Releases

- Releases are built in GitHub Actions on a tag (`.github/workflows/release.yml`): `checksums.txt` signed with cosign
  keyless, build provenance, an SBOM per archive, `govulncheck` and a bit-for-bit rebuild check before publishing; a
  snapshot build on every pull request and `govulncheck` weekly. How to check a download:
  [docs/verify.md](docs/verify.md), or `make verify-release TAG=…`.
- golang.org/x/net 0.57.0 → 0.60.0: govulncheck found five HTTP/2 advisories in called code.

### Tests on kind

- `test/e2e/scenarios`: ten scenarios that compare what kube-belay said in the prompt with what the cluster then did,
  on a 3-node kind cluster with metrics-server, after the demo in the same CI job: GC cascade, drain with
  PodDisruptionBudgets, Service traffic, an exec credential plugin, StatefulSet volumes, an HPA, a finalizer, an
  aggregated API, token Secrets, exec/attach/port-forward/`logs -f`. The gaps they found (a StatefulSet scale-down
  that deletes a volume under "no known risk", a StatefulSet delete that lets a Terminating PVC go unnamed, custom
  resource deletes, finalizer removal) are asserted as today's behaviour, and listed in
  [docs/tested.md](docs/tested.md#kind-scenarios-said-vs-did). `make e2e-scenarios` runs the halves that need no
  controllers on envtest.

### Documentation

- The README is cut to a page; the detail moved, unchanged and then brought up to date, into
  [docs/](docs/README.md): getting started, how it works, prompts, agent messages, rules, status, history and more.
- `make check-links` checks every relative link and anchor in the `.md` files (also in CI).

## v0.1.0 (2026-11-28)

The first pre-release. Archives for darwin and linux (amd64, arm64) and `checksums.txt` are attached to the GitHub
release; they were built with goreleaser on the author's machine and are not signed. No packages, no krew-index
entry. What is proven and how is in [docs/tested.md](docs/tested.md); what is not is listed there too.

### What v0.1 is

`kube-belay serve`: a local HTTPS proxy between an AI agent and kube-apiserver, with the approval prompt in the same
terminal. Reads pass; every write is replayed with `dryRun=All`, its blast radius worked out (deletes), judged by 27
consequence rules (KB101–KB154), decided by `belay.yaml` (allow / ask / deny, strictest wins) and, when asked, held
until a person presses a key. Also: `--observe`, `log` (hash-chained JSONL, `log verify`, `log --summary`),
`policy check`, `doctor`, `agent-rules`, and `make try` (envtest, no Docker).

### Built in five steps, four adversarial review rounds

- **v0.1** (PR #1): the proxy, classification, dry-run replay, blast radius, the rules, the policy, the prompt, the
  log, the kind end-to-end job.
- **Round 1** (PRs #2, #3): a code review found 2 critical, 7 high, 7 medium and 11 low problems. Fixed among them:
  a dry run of a DELETE that really deleted (the body overrides `?dryRun`), keys typed ahead answering the next
  prompt, escape sequences in the prompt, data loss hidden when the blast budget ran out, "yes to similar" covering a
  scale to zero. Added for a first run: `make try`, `--policy builtin`, create facts, `[r]`, batch lists, no-op
  passes, Secret name tables, `--observe`.
- **Round 2** (PRs #4, #5): a review found 2 critical, 6 high, 6 medium and 9 low problems, and a real agent (Claude
  Code with Haiku) went around kube-belay through `make try`'s admin kubeconfig in 13 turns. Fixed among them: Secret
  values in answers to writes, real changes passing as no-ops, `[r]` covering unseen writes of any kind, an
  agent-written `./belay.yaml` weakening the rules unseen, fake lines in the prompt. Added: agent texts that name
  "your user", `agent-rules`, one review per Helm command, Secret lists without values, the out-of-band detector.
- **Round 3** (PR #6, and this release prep): a review found 1 critical, 2 high, 4 medium and 8 low problems; 13
  real-agent runs on the round-2 code. Fixed: the Helm release grant could be opened by a yes to any write the agent
  annotated, and a Secret labelled like a record came back with its values (now only a yes to a record read starts
  it, and only genuine records keep values); a listed Secret written back erased its values with a prompt that showed
  `(redacted) → (redacted)` (now kube-belay marks emptied Secrets and refuses to write them back, and KB135 says
  ERASES); `[r]`'s "plain" kinds included externalIPs Services, HPAs, PDBs and kube-system ConfigMaps such as
  `aws-auth` (now creates of four kinds only, nothing in system namespaces; KB117, KB119, KB120, KB121);
  service-account-token Secrets minted credentials through a plain write (now denied); the out-of-band detector was
  silenced by one no-op write (now harder to silence; the remaining window is in threat model A10); an `ask` rule
  could lower a built-in deny; cluster warnings could speak as kube-belay (the `cluster says:` prefix; round 4 found
  a look-alike dash that still came through); no signal for prompt floods (now `[p]`). Documented as limits:
  `make try`'s etcd is open to every local process; the no-op/forward window.
- **Round 4** (PR #8): a review found 1 critical, 4 medium and 7 low problems. Fixed: under a Helm release grant a
  forged release record was stored unasked, and the person's own later `helm upgrade` deleted an object never in the
  chart and `helm uninstall` ran a hook nobody saw (now every record write that changes what the record tells Helm is
  asked with KB154, which lists its objects and hooks; only status rewrites pass; 12 prompts for install, upgrade and
  uninstall of `helm create`'s chart instead of 10); bootstrap token Secrets were an ordinary write (now denied as
  credentials); EndpointSlices, Endpoints and Gateway API routes moved a Service's traffic with "no known risk" (now
  KB119, never covered by `[r]`/`[a]`); `[r]` covered a new Service named `kubernetes`; and seven lows (a no-op
  write followed by a quick change around kube-belay hid it from the out-of-band detector; `kube─belay` in a
  cluster warning; PDB `"00%"`; HPA metric changes; `[p]`'s text; a policy file's message in kube-belay's voice;
  KB135 not naming removed annotations).

### Known limits

A seat belt, not a security boundary: an agent that runs as your OS user can find other credentials, and kube-belay
does not prevent it. See [docs/threat-model.md](docs/threat-model.md).
