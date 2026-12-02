# preview: what would this command do to my cluster?

```
kube-belay preview -- kubectl delete namespace shop
kube-belay preview -- kubectl apply -f deploy.yaml
kube-belay preview -- helm upgrade web ./chart -n shop
```

<p align="center"><img src="img/preview.gif" alt="A terminal: kube-belay preview -- kubectl delete namespace shop reports that nothing was changed, that the delete would take 10 more objects with it, KB101 critical, KB102 the volume's data is destroyed, KB104 stops 4 pods; then kubectl get ns shop shows the namespace is still Active" width="900"></p>

(Recorded on a local envtest API server with `bash scripts/record-preview-gif.sh`; run it again when the report's
wording changes.)

`preview` runs the kubectl or helm command against your cluster and **changes nothing**. Reads go to the cluster. Every
write the command sends stops at kube-belay: it is sent to the API server as a dry run (`dryRun=All`), explained by
the same rules as in `serve` ([rules.md](rules.md)), and the command gets the dry run's answer. It needs no second
terminal, no agent and no setup: your kubeconfig, one command.

```
──── #3 ─ DELETE namespace shop ────────────────────────────────────────────
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  Deleted with it: 6 more object(s) (Pod 3, Deployment 1, ReplicaSet 1, Service 1)
  What follows (kube-belay's reading, not the API server's):
    ✖ KB101 deletes namespace shop and everything in it: 6 objects (Pod 3, Deployment 1, ReplicaSet 1, Service 1)
    ▲ KB104 stops 3 pod(s)

1 write(s) previewed, none sent: 1 critical.
```

Flags: `--kubeconfig`, `--context` (which cluster, as for `serve`); `-o json` (the same report for scripts);
`--fail-on high` (exit status 3 when a finding is at least that severe, or a write was not judged: it could not be
dry-run, or the dry run refused it; or the client failed before any write or was stopped); `--full`
(every changed field and each request body); `--timeout` (60 s) and `--settle` (5 s), see below.

## Why the command is answered, not refused

If kube-belay refused each write, Helm would stop at its first one (its release record) and you would see one write
of five. So a previewed write is answered with what the API server's dry run returned, and the client goes on:
`helm install` shows its record and every object of the chart, `kubectl apply -f` of ten objects shows ten.

The price: the client believes its writes happened. What it prints ("deleted", "configured", "deployed") is not true,
so `preview` does not show the client's output; when the command sent no write and failed, its error is shown. Helm
reads back the record it "wrote", does not find it and ends with an error: that is the preview, not your chart.

## How nothing gets through

- Preview mode never forwards a write. It answers from the dry run.
- Every connection from kube-belay to the API server in a preview goes through a guard that carries only GET/HEAD
  requests and requests the API server itself treats as a dry run (the query says `dryRun=All`; for a DELETE with a
  body, the body's `dryRun: [All]`, because the API server then ignores the query). It refuses protocol upgrades.
  Anything else is an error before it leaves your machine.
- exec, attach, port-forward, proxy, token requests and impersonation are refused. An access review
  (`kubectl auth can-i`) is sent as a dry run too. Each request refused this way is listed in the report ("kube-belay
  REFUSED n request(s) … NOT previewed", `refusedRequests` in `-o json`), and `--fail-on` counts it as not judged.
  A client that fails before any write reads "FAILED … kube-belay does NOT know what the command would do", not
  "sent no write".
- A write to an aggregated API (metrics-server and the like) is not dry-run, because such a server may ignore
  `dryRun`; it is shown as "could not preview".
- Secret values do not reach the client, except Helm's own release records, which Helm cannot work without; and the
  client's output is not shown.

The tests run the real kubectl and Helm against a real API server with a recorder under the guard: a test fails when
any request the API server would act on goes out, and the cluster is compared before and after
([tested.md](tested.md#wave-2)).

## What the command may be

`preview` runs `kubectl` or `helm` only, with a subcommand it knows (kubectl: apply, create, delete, patch, replace,
scale, set, label, annotate, rollout, autoscale, expose, taint, cordon, uncordon, drain, run, get, describe, diff,
auth; helm: install, upgrade, uninstall, rollback, test, status, list, get, history). A plugin is another program, and
`exec`, `port-forward`, `edit` and `cp` have nothing to preview.

So that exactly the subcommand it checked is the one that runs (reviewers of a Claude Code hook over `preview`, which
is not shipped, showed each of these going wrong; see [design.md](design.md#tried-not-shipped-a-claude-code-hook-over-preview)):

- **The subcommand comes first**, after at most the namespace: only `-n V`, `--namespace V` and `--namespace=V` may
  come before it (`kubectl -n x delete ns shop`), with a value that is a plain name, not starting with `-` and not a
  subcommand's name (`-n apply`, `-n proxy`, `-n plugin` are refused); the client's own `--context` is refused
  everywhere, since `preview` has its own. Any other flag goes after the subcommand. kubectl and
  Helm find their subcommand by skipping flags, and a flag they do not know takes the next word as its value; before
  this rule, `kubectl --helm-command apply kustomize kz --enable-helm --helm-command=./evil` was checked as `apply`
  and ran `kubectl kustomize`, which ran `./evil`.
- **A subcommand with children names a built-in one next**: `create configmap` (and its short names), `create secret
  generic|tls|docker-registry`, `create service clusterip|…`, `set image|env|…`, `rollout restart|undo|…`, `auth
  can-i|reconcile|whoami`, `apply set-last-applied|view-last-applied`, `helm get values|…`. An unknown child of
  `kubectl create` is a plugin (`kubectl-create-zzz` on `PATH`). `apply edit-last-applied` (an editor) and `create
  token` (a credential) are not run. With `create -f` or `apply -f`, no other word may be a child's name.
- **`--` is no flag's value**, and a bare `--` is allowed only before the container command of `kubectl run` and
  `create deployment|job|cronjob`; `create -f` and `apply -f` take no other word (`kubectl apply --field-manager -- edit-last-applied …` ran an editor).
- **Every flag must be known**, with whether it takes the next argument as its value, for that subcommand. The table
  (`internal/cli/previewflags_gen.go`) is measured on kubectl 1.34 and Helm 4.3 by `scripts/gen_preview_flags.py`:
  a flag that takes a value only after `=` (`--dry-run`, `--validate`, `--cascade`, Helm's `--wait`) is told apart
  by running it before `--help`. A flag that is not in the table is refused. With another version of kubectl or
  Helm, a newer flag is refused, and one whose arity changed would be read wrong: `preview` reads the client's version
  and prints a WARNING line (`versionWarning` in `-o json`) when its major.minor is not the table's; regenerate the
  table for it (the script stops with an error on a help format it cannot read, such as kubectl 1.21's).
  kubectl 1.37 gets no warning: its table, measured on v1.37.3, has the same command paths, no shared flag with
  another arity (envtest `TestW3PreviewFlagTableMatchesClients`, hidden flags included, and the path agreement fuzz
  passed with it), hides `run --filename` (deprecated and ignored, still takes a value), and adds `--proxy-url`, `--as-user-extra` (both refused as pointing past kube-belay or impersonating),
  `run --detach-keys` and `diff --show-secrets` (not in the table, so refused) (`sameFlagVersions` in
  `internal/cli/previewargs.go`). kubectl 1.35 and 1.36 and Helm 3 have not been measured and get the warning.

The client gets a temporary kubeconfig that points at kube-belay. So that it cannot reach the cluster any other way,
`preview` refuses flags that name another kubeconfig, server, credential or identity (`--kubeconfig`, `--server`/`-s`,
`--context`, `--cluster`, `--user`, `--token`, `--as…`, the TLS flags, `--kuberc`; Helm's `--kube-…`), and
`--post-renderer`, which runs a local program, `--edit` (an editor), and flags that write files where the command
says (kubectl `--cache-dir`, `--profile`, `--profile-output`; Helm `--output-dir`, `--dependency-update`). It drops
`KUBECONFIG`, every `KUBECTL_…` variable, `HELM_KUBE…`, `HELM_DRIVER…`, `EDITOR`, `VISUAL`, `KUBE_EDITOR` and the
in-cluster variables from the client's environment, switches kuberc off, gives the client a `PATH` of the system folders only, starting the client by its absolute path (no plugin or
editor from a folder the caller's `PATH` adds, the client's own folder included), and gives Helm an empty plugin
folder: a downloader plugin (helm-secrets' `secrets://`, for one) is a local program Helm would
run for a chart reference, so in a preview such a reference fails with "scheme not supported".

**A chart the agent wrote can read your files and fetch.** Rendering runs the chart's templates: they can put a
local file (`--set-file`, `-f`, `.Files`) or your kubeconfig into the objects `preview` prints (an image name, a
ConfigMap value), and a `values.schema.json` `$ref` makes Helm fetch the host it names. `preview` refuses
`--enable-dns` (host lookups from templates), but it does not stop the rest: you chose to run it. **Do not paste
`preview` output of an agent-written chart back to the agent.**

What `preview` does not stop: the client still reads local files and fetches what you name (`kubectl apply -f
https://…`, `-k` with a remote base, a chart from a repository) by itself, outside kube-belay. What it fetches is
still only dry-run.

kubectl's discovery and HTTP cache goes into the preview's own temporary folder (`KUBECACHEDIR`), not
`~/.kube/cache`. The client is looked up once on your `PATH`, its symlinks resolved, and that file is probed for its
version (with a small allowlisted environment, at most 5 s) and run by its path. Helm's own homes are yours (a chart
reference needs your repositories).

The client runs in a process group of its own; the whole group is killed when the preview stops the client and
when the client ends.

`kubectl delete` gets `--wait=false`: nothing is deleted, so kubectl would wait for the object to go for ever. The
delete request is the same.

## Before a deploy, in a pipeline

The command in a pipeline is yours, written in the pipeline file, so `preview` can stand in front of it there. It reads
the live cluster, so it says what this upgrade does to what is running now, which a manifest check cannot:

```yaml
# a job step with kubectl or helm, kube-belay and a kubeconfig for the cluster on PATH / in KUBECONFIG
- run: kube-belay preview --fail-on high -o json -- helm upgrade web ./chart -n shop > preview.json
- run: helm upgrade web ./chart -n shop    # runs only when the preview step passed
```

`--fail-on high` exits with status 3, which fails the step, when a write has a high or critical finding or could not be
judged, when the client failed before any write, or when it was stopped (writes after that are not shown); `--fail-on
critical` is the softer start. It is a check before the step, not a gate: the next step runs whatever the file says.

- The credentials need the same RBAC verbs as the real command: a dry-run write is authorized as a write. A read-only
  account is refused in the dry run and fails the step.
- A release's first install (`helm upgrade --install` of a new release) always has KB154 (high) on Helm's release
  record, so `--fail-on high` fails it; an upgrade of an existing release does not.
- Leave `--wait` (and Helm flags that imply it) out of the previewed command: `preview` stops a client that waits, and a stopped
  preview fails the step. A chart with pre-install or pre-upgrade hooks stops at the hook in the same way, and writes
  that depend on an earlier write are counted as not judged (next section).

Not run in a real pipeline yet: the exit status and the JSON were checked on a local API server
([tested.md](tested.md)).

## What a preview does not show

- **Anything after the write.** What controllers, operators, webhooks and Helm hooks do with a change is not modelled,
  as in `serve`.
- **Writes that depend on an earlier write having happened.** The cluster does not change between two writes of one
  command, so the second is judged against the cluster as it is now. `kubectl apply` of a Namespace and a RoleBinding
  in it shows the binding as refused ("namespace not found"), and **what the binding grants is not judged**: the real
  command would create both. The summary counts such writes ("REFUSED … NOT judged"), `-o json` has them as
  `refusedInDryRun`, and `--fail-on` does not pass them. Preview the second part again once the first exists. Helm's
  last update of the record it created in the same command is refused the same way and is not counted.
- **What a waiting client would send later.** A command that waits (a Helm hook, `--wait`, `kubectl drain` waiting for
  pods to go, `rollout status`) never sees what it waits for. `preview` stops it 5 s after its last write
  (`--settle`) or after 60 s (`--timeout`) and says so; writes it would have sent after the wait are not shown. Helm
  charts with pre-install or pre-upgrade hooks stop at the hook.
- **Other tools.** Only kubectl and helm.

`preview` is for you, with your kubeconfig, at your terminal. It is not a gate: a command you then run for real is not
checked against what you previewed. For an agent, use `serve`.

## Can I use this from an agent hook?

Not as shipped. A Claude Code hook that ran `preview` on the agent's command and showed the result in the permission
prompt was built and attacked in seven review rounds; each round proved a hole, because a hook runs the agent's text
before you agree, so every program, file, cache, environment variable and settings rule it touches is in reach of
the agent. It is not in this release: [design.md](design.md#tried-not-shipped-a-claude-code-hook-over-preview) says
what it was, what each round found and what would have to be true to ship it. Run `preview` yourself, and do not
paste its output of an agent-written chart back to the agent.
