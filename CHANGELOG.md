# Changelog

## v0.5.0 (2026-12-29)

Seven more writes that said "no known risk" now say what they do: protection, access and ways in that go away.

### New

- **KB136** (high) a PersistentVolume's reclaim policy, or a StatefulSet's claim retention policy, changes to
  `Delete`; critical when the volume is Released, because it is then reclaimed at once.
- **KB137** (high) an Ingress, or a Gateway API Gateway or route, is deleted: the hosts that lose their way in are
  named.
- **KB138** (high) a ConfigMap, Secret or ServiceAccount is deleted that pods use now, counted from the live cluster.
- **KB139** a Job with active pods is suspended (high); a CronJob is suspended (warn).
- **KB140** (high) a DaemonSet's `nodeSelector` or required node affinity gets narrower: the nodes it leaves are counted.
- **KB144** (high) a CustomResourceDefinition stops serving a version.
- **KB145** (warn) a Role or a binding is deleted, or a binding loses subjects: who loses access is named.
  [docs/rules.md](docs/rules.md).

### Fixed

- One write that set a StatefulSet's `whenScaled: Delete` and lowered its replicas was judged by the old policy: it said
  the claims stay, and they are deleted. It now has KB122 and, for a volume with reclaim policy Delete, KB102. The
  reverse write no longer reports a loss.

### Changed

- When a dry run fails on a workload or pod, the consequences kube-belay could not rule out now include a floating
  image (KB123), an autoscaler that resets the replicas (KB128) and access to the node (KB141). A policy that denies
  one of these now also denies such a write when it cannot be simulated.

## v0.4.0 (2026-12-21)

What a pod is handed: the Secrets it can read and the power of its service account. Removed containers and guardrails
no longer say "no known risk". The release binaries are built with Go 1.27.5 and `golang.org/x/net` v0.64.0.

### New

- Two consequence rules for a way around the guard on Secrets and RBAC. **KB142** (warn) names the Secrets, with keys
  and never values, that a container can newly read: a pod that prints one puts it in its log, and reading a log does
  not ask. **KB143** (high) says what the service account of new pods may do (`cluster-admin`, `edit`, reading
  Secrets, exec …), from the RoleBindings and ClusterRoleBindings of the live cluster, those through groups and in
  other namespaces included. An image change, a scale, a restart, and an account without dangerous roles stay quiet.
- Three consequence rules for writes that said "no known risk": **KB118** a container, init container or named
  container port removed; **KB132** a guardrail removed or weakened (a NetworkPolicy deleted, a validating or mutating
  webhook removed or set to `failurePolicy: Ignore`, an admission policy or its binding deleted, pod-security
  `enforce` relaxed); **KB134** a node deleted, cordoned, or given a NoSchedule or NoExecute taint. Everyday edits
  stay quiet: adding a container, an image bump, a webhook certificate rotation, tightening pod-security, uncordoning.
  Deleting a webhook configuration, and Fail → Ignore, are critical (the word `yes`). [docs/rules.md](docs/rules.md).
- The session summary (printed when `serve` stops, in observe mode too, and by `log --summary`) lists the first ten
  writes with a high or critical finding: request number, action, object, its most severe findings and what became of
  it. A day of `serve --observe` now ends with the writes that would have hurt, not only counts.

### Security

- `golang.org/x/net` v0.64.0 and Go 1.27.5: `govulncheck` failed on the older versions.

### Changed

- KB131 and KB143 name a role that can list every resource (it reads Secrets too; it had no finding when it lacked
  `get`), name the Secrets of a role limited by `resourceNames`, and no longer call a role dangerous that may only
  impersonate `userextras`.
- The krew plugin `belay` is in krew-index (kubernetes-sigs/krew-index#6772, merged 03.12.2026): `kubectl krew install
  belay`. The README and the docs say so; an install from the index has not been tried yet.
- `preview --fail-on` also exits 3 when the client failed before it sent any write, or was stopped (`--settle`,
  `--timeout`): preview did not see the whole command, so it is not a pass.
- `preview` no longer warns about kubectl 1.37: its flags, measured on v1.37.3, take their values as in the 1.34
  table; its four new flags stay refused; `run --filename`, now hidden and ignored, still takes a value. kubectl 1.35, 1.36 and Helm 3 still get the warning (not measured).

## v0.3.0 (2026-11-30)

Wave 2: prompts that say something new, ten more rules, and one command (`preview`) to see what kube-belay says.
Wave 3: `preview` made stricter, Homebrew cask, a sandbox recipe. Quiet mode and a Claude Code hook were tried and are
not shipped (below).

### New

- `kube-belay preview` is stricter about what it runs (from seven review rounds of a Claude Code hook over preview,
  which is not shipped, see "Not shipped" below). Details under Security and Changed.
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

### Security

- **`preview` could be made to run a different subcommand than the one it checked.** A flag in front of the
  subcommand that kube-belay took for a boolean swallowed the next word in kubectl's and Helm's own reading, so
  `kubectl --helm-command apply kustomize kz --enable-helm --helm-command=./evil` was checked as `apply` and ran
  `kubectl kustomize`, which ran `./evil`; `helm --version install plugin install ./plg` ran a plugin's install hook;
  `kubectl apply --field-manager -- edit-last-applied …` ran an editor. `preview` merged to `main` after v0.2.0 and is
  in no release (`git tag --contains` the merge lists none), so no released version has the hole. Fixed: the
  subcommand comes first (only `-n V`, `--namespace V`, `--namespace=V` may come before it); a subcommand with
  children names a built-in child next; every flag must be in a table of the flags kubectl 1.34 and Helm 4.3 take on
  that command, with whether it takes a value (measured on the binaries by `scripts/gen_preview_flags.py`, measured
  again by an envtest test); unknown flags are refused; `--` is no flag's value and ends the flags only for `kubectl
  run` and `create deployment|job|cronjob`; `create -f` and `apply -f` take no other word. A seeded fuzz of 1500
  accepted argument lists finds no case where the real client runs another subcommand.
- Also refused: `--edit` and `apply edit-last-applied` (an editor), `create token`, `--cache-dir`, `--profile`,
  `--profile-output`, Helm `--output-dir`, `--dependency-update` and `--enable-dns`.
- The client gets a `PATH` of the system folders only and is started by its resolved absolute path (no plugin or
  editor from a folder your `PATH` adds); no `KUBECTL_*`, `EDITOR`, `VISUAL`; it runs in its own process group, killed
  with everything it started when the preview stops it; its discovery cache goes to the preview's own folder, not
  `~/.kube/cache`. The version probe gets an allowlisted environment and a time limit.
- KB151 quotes the API server's message as the server's words, with "kube-belay" in it defused (an object name the
  agent wrote could read as kube-belay's own line); words of the command in preview's refusals are quoted the same way.

### Changed

- **Commands `preview` now refuses** (put flags after the subcommand, use a built-in subcommand): a flag in front of
  the subcommand other than `-n`/`--namespace` (`kubectl -A get pods`, `kubectl --context x …`: `preview` has its own
  `--context`); a flag kube-belay does not know for that command; an unknown child of `create`, `set`, `rollout`,
  `auth`, `apply` or `helm get`; a bare `--` outside `run`/`create deployment|job|cronjob`; the flags listed under
  Security.
- **A WARNING line** when the client is not kubectl 1.34 or Helm 4.3 (`versionWarning` in `-o json`): another
  version's flags may be read wrong. The report names the client's path and version (`clientPath`, `clientVersion`).
- **Requests kube-belay refuses to send** (exec, attach, port-forward, proxy, a token, a protocol upgrade) are listed
  (`refusedRequests`) and count for `--fail-on`; a client that fails before any write says "FAILED … kube-belay does
  NOT know what the command would do" instead of "sent no write".

- **KB102 (data loss, critical) fires in three more cases**: a StatefulSet scale-down with `whenScaled: Delete` (on
  kind, scale 3 → 2 destroyed a volume and the prompt said "no known risk"); a write that stops the last pod a claim
  already being deleted was waiting for; removing the last finalizer of such a claim.
- **`[a]` ("yes to similar for 10 minutes") is removed.** A yes covers the request it answers. `[r]` stays for now.
- **KB125** resolves `maxSurge` and `maxUnavailable` as the Deployment controller does: replicas 1, `maxSurge: 0`,
  `maxUnavailable: 25%` stops the only pod first, and fires now.
- A write that unpauses a Deployment says, at info (KB116), that it rolls out whatever was changed while it was paused.
- KB128 says, at info, when the HorizontalPodAutoscalers could not be listed in full (an error, or more than one
  page: until now a second page was not read and nothing was said). A loud `!!!` line is never dropped while a prompt
  is open.
- **KB154**: a Helm release record that follows a stored revision is compared with it. The same objects and hooks is
  info and passes on the release grant, so an ordinary `helm upgrade` asks once less (11 prompts for install, upgrade
  and uninstall of `helm create`'s chart, 12 before). An added object, an added or changed hook, a changed RBAC
  object or a pod spec that newly reaches its node stays high. Known limit: other changes in the manifests' text of a
  forged revision are not seen; a `helm rollback` to it would apply them.
- With the new rules, some writes that had no finding now have one at high, so `[r]` and the Helm grant do not cover
  them, and a policy rule with `severityAtLeast: high` now matches them.

### Wave 3: Homebrew, krew and a sandbox recipe

- The release can publish a Homebrew cask to `andronaft/homebrew-tap` (`homebrew_casks` in `.goreleaser.yaml`). The
  upload is skipped while the secret `HOMEBREW_TAP_TOKEN` is missing, so releases work as before. The tap and the
  secret exist since 30.11.2026; v0.3.0 pushed the first cask (its sha256 lines match `checksums.txt`; not yet
  installed with `brew`). [docs/packages.md](docs/packages.md).
- A 20-second GIF of `preview` at the top of the README, recorded on envtest by `scripts/record-preview-gif.sh`.
- README: the rule table and "What it does not know yet" now match the rules on `main` (KB122–KB130, KB155).
- The draft krew manifest `deploy/krew/belay.yaml` points at v0.3.0 with its sha256 sums; installed with krew on macOS and submitted to krew-index
  (kubernetes-sigs/krew-index#6772, in review).
- [docs/sandbox.md](docs/sandbox.md): settings for Claude Code's sandbox on macOS so the agent's commands cannot read
  kubeconfigs or cloud credentials and reach the cluster only through kube-belay, with what it does not close (Linux,
  local clusters, hooks and MCP servers) and a check list. Nobody has run it yet.

### Not shipped

- Not shipped: quiet mode (`--policy quiet`), see [docs/design.md](docs/design.md#tried-not-shipped-quiet-mode).
  Seven review rounds; six proved a silent pass. `[r]` stays. The code is at tag `archive/w3-quiet`.
- The Claude Code hook over `preview` (`kube-belay hook claude-code`): seven review rounds each proved a hole, the
  last one after the fixes held everywhere else; it stays at the tag `archive/w3-hook`. What it was, what each round
  found and what would have to be true to ship it: [docs/design.md](docs/design.md#tried-not-shipped-a-claude-code-hook-over-preview).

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
