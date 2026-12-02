# kube-belay documentation

Start with the [README](../README.md). Then, by question:

| Question | Page |
|---|---|
| Why not read-only access, a sandbox, `kubectl diff` or another guard? | [faq.md](faq.md) |
| How do I try it, run it on my cluster, or watch first (observe mode)? | [getting-started.md](getting-started.md) |
| What would this kubectl or helm command do to my cluster, without changing it? | [preview.md](preview.md) |
| What does the prompt show, and what do the keys do? | [prompts.md](prompts.md) |
| What exactly happens to a request (credentials, approval, hold, no-ops, `[r]`, Secrets, Helm)? | [how-it-works.md](how-it-works.md) |
| What does the agent read back? | [agent-messages.md](agent-messages.md) |
| How do I wire Claude Code, Cursor or Codex to it? | [agents.md](agents.md) |
| How do I write `belay.yaml`, and which consequence rules exist? | [rules.md](rules.md) |
| What is logged, and how do I verify the log? | [log.md](log.md) |
| What is it not, and how do I close the easy bypasses? | [bypasses.md](bypasses.md), [threat-model.md](threat-model.md) |
| How do I keep Claude Code's commands away from my kubeconfigs and the API server (macOS, not yet tried)? | [sandbox.md](sandbox.md) |
| What is tested, and what is not? | [status.md](status.md), [tested.md](tested.md) |
| A real `make try` run, unedited | [try.md](try.md) |
| How do I check a downloaded release, or rebuild it bit for bit? | [verify.md](verify.md) |
| Homebrew (ready) and krew (in review): what each proves about the binary | [packages.md](packages.md) |
| The design | [design.md](design.md) |
| What the review rounds changed | [history.md](history.md), [CHANGELOG.md](../CHANGELOG.md) |
| Building and testing kube-belay | [development.md](development.md) |
| Other tools in this space | [related-work.md](related-work.md) |
