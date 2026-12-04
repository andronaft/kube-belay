# Getting started in detail

The README has the short version. This page has the whole of `make try`, `serve` on your own cluster, and observe
mode.

## Installing

- **The release archive** (macOS and Linux, amd64 and arm64): the README's
  [commands](../README.md#try-it-in-two-minutes); how to check it against the signed checksums: [verify.md](verify.md).
- **From source:** `go install github.com/andronaft/kube-belay/cmd/kube-belay@latest` (Go 1.26 or newer), or
  `make build` in a checkout.
- **Homebrew:** `brew install --cask andronaft/tap/kube-belay` (the tap `andronaft/homebrew-tap`; each release writes
  the cask). CI installs it on a macOS runner after every release; what that proves and what it does not:
  [packages.md](packages.md).
- **krew:** `kubectl krew install belay`, then run it as `kubectl belay …` (in krew-index since 03.12.2026). What
  krew checks and what it does not: [packages.md](packages.md#krew).

## `make try`

```bash
git clone https://github.com/andronaft/kube-belay && cd kube-belay
make try        # a local API server with a demo namespace: no Docker, no cluster (needs Go 1.26+)
export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig   # in the agent's terminal; make try prints it
```

`make try` builds kube-belay and downloads envtest's kube-apiserver, etcd and kubectl (once, about 100 MB, with
`setup-envtest`). It then starts a local API server and seeds a demo namespace `shop`: a Deployment with 3 pods, a
Service, a PVC whose volume has reclaim policy Delete, and a Secret. Then it runs `kube-belay serve` in your terminal
with the built-in rules, and prints the lines to paste into a second terminal, which plays the agent:

```bash
export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig
export PATH="<envtest's folder>:$PATH"    # make try prints the exact path: envtest's kubectl 1.34
kubectl patch svc web -n shop -p '{"spec":{"selector":{"app":"web-v2"}}}'     # now look at the first terminal
```

The prompt this raises, and the note typed in answer, are in [prompts.md](prompts.md#a-service-change); what the
agent's terminal printed is in [agent-messages.md](agent-messages.md#a-rejection-with-a-note). The whole transcript is
in [try.md](try.md).

The envtest API server has no kubelet: pods never really run there, so `exec`, `logs` and `port-forward` do not work
in `make try`. Ctrl-C stops everything.

### A demo cluster: never put real data in it

**`make try` is a demo cluster: anything on this machine can read and write it; never put real data in it.** envtest's
etcd listens on `127.0.0.1` without TLS or a password (envtest gives no way to change that), so any local process,
of any user, can read and write every object in it with one `curl`, the demo Secret included. The admin kubeconfig is
written to a private temporary folder, opened as file descriptor 3 only by the subshell that becomes `serve` (`ps`
shows `--kubeconfig /dev/fd/3`), deleted before `serve` starts, and the descriptor is closed once `serve` has read it
(on Linux an open descriptor of a deleted file can be read through `/proc/<pid>/fd` by the same user). envtest's own
admin files in the temporary folder are deleted once the API server runs. An agent running as your user can still
find a way in (the processes' memory, the etcd port on `ps`). `kube-belay doctor` lists what it can find. What the
real-agent tests found here is in [history.md](history.md#make-try).

## With your own cluster

Terminal 1, yours:

```bash
kube-belay serve --context <your context> --policy builtin
```

It prints a banner like this one (from the `make try` run in [try.md](try.md), paths shortened):

```
kube-belay v0.2.0-7-g8414a41-dirty
  cluster   envtest (https://127.0.0.1:57183/, Kubernetes v1.34.1)
  proxy     https://127.0.0.1:57366  (session envtest-3df84a)
  rules     built-in defaults: reads pass; Secret reads, writes, exec and port-forward wait for you
            a write that changes something waits for you, unless your [r] or Helm yes covers it
  wait      a held request waits 1m40s, then the agent is told to wait for you
  log       ~/.local/state/kube-belay/audit
  agent     export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig
            and give the agent the rules: kube-belay agent-rules >> CLAUDE.md (or AGENTS.md)

Run your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.
```

The second `rules` line is printed only when the policy weakens nothing; a no-op and a dry run change nothing, and
what `[r]` and a Helm release yes cover is in [how-it-works.md](how-it-works.md#what-passes-without-you).
Reads that pass are counted, not printed one by one (`N read(s) passed since …`); `kube-belay serve --show-reads`
prints each one. Every read is in the log either way.

Terminal 2, the agent's: paste the `agent` line, then start the agent (`claude`, or any agent). Inside it,
`kubectl config current-context` says `belay-<your context>`. `kube-belay agent-rules >> CLAUDE.md` (or `AGENTS.md`)
gives the agent a short instruction file for kube-belay's answers; [agents.md](agents.md) has the details for Claude
Code, Cursor and Codex-style agents, and optional deny rules (a fence, not a wall). With that file, one model in one
test run refused to go around kube-belay when its user asked it to; without it, it went around.

When you press Ctrl-C, `serve` prints a summary of the session (passed, asked, approved, rejected, timed out, changes
seen that did not go through kube-belay, and the first ten writes with a high or critical finding with what became of
each). An approved `kubectl scale` is not counted there. `make try` builds `bin/kube-belay`; to type `kube-belay …` elsewhere,
`export PATH="$PWD/bin:$PATH"` in the checkout or `go install ./cmd/kube-belay`.

Which policy file `serve` uses, and how it tells you when one is weaker than the built-in defaults, is in
[rules.md](rules.md#which-rules-are-in-force).

The version line shows `git describe` when built with `make build` in a git checkout, and `0.1.0-dev` otherwise. If
you restart `serve`, the agent's kubeconfig keeps its path (with a new port and token), so the agent does not need to
be restarted.

## Observe mode: watch a real day of work first

```bash
kube-belay serve --context <your context> --observe
```

**Observe mode protects nothing.** Every request goes through to the cluster. Every write is still dry-run, explained
on the serve screen as `OBSERVE would ASK …` or `would DENY …` with its findings, and logged, and the agent gets a
warning on each write (`kube-belay (observe mode, nothing is protected): this would ask …`). When you stop it, `serve`
prints how many writes there were, how many would have asked you or been denied, the top findings and a suggested
starting `belay.yaml`, also written to `~/.local/state/kube-belay/<context>/suggested-belay.yaml` for you to read
before you use it, then the session summary, whose list of writes with a high or critical finding shows what
went through that would have asked you about something serious. The banner does not say that writes wait for you and gives no hold time in observe mode: one line
says the rules only decide what the summary counts as "would have asked you".
