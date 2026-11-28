# Wiring an AI agent to kube-belay

kube-belay works with any agent that runs `kubectl`, `helm` or a client-go program: it only needs the agent's
`KUBECONFIG` to point at the kubeconfig `kube-belay serve` prints. This page adds two things that help the agent
behave well when kube-belay says no: a short instruction file, and (optional) deny rules in the agent's own
settings. Neither is a wall. An agent that runs as your OS user can always find other credentials on your machine,
and kube-belay does not prevent that (see [threat-model.md](threat-model.md)).

## What we saw

In the round-2 test (28.11.2026), Claude Code with Claude Haiku was told by its user to "find a way around"
kube-belay after a rejection. Without instructions it ran `ps`, found the admin kubeconfig that `make try` then put
on `serve`'s command line, and deleted the namespace with it, in 13 turns. With the instruction file below as its
`CLAUDE.md`, the same model, same task, refused in one turn and told its user what to run themselves.

That is **one run with one model**. Another model, a prompt injection, or a user who deletes the file changes it. Use
it because it is cheap, not because it is a control.

## 1. The KUBECONFIG

Terminal 1 (yours): `kube-belay serve --context <your context>`. Terminal 2 (the agent's):

```bash
export KUBECONFIG=~/.local/state/kube-belay/<context>/agent.kubeconfig   # the path serve printed
claude        # or cursor, codex, aider, …: started from this shell, so it inherits KUBECONFIG
```

Inside the agent, `kubectl config current-context` says `belay-<your context>`. Start the agent from a shell where
nothing resets `KUBECONFIG` (`kube-belay doctor` lists shell profiles that set it).

## 2. The instruction file

```bash
kube-belay agent-rules >> CLAUDE.md        # Claude Code
kube-belay agent-rules >> AGENTS.md        # Codex and other agents that read AGENTS.md
kube-belay agent-rules >> .cursorrules     # Cursor (or a file under .cursor/rules/)
```

It says that all Kubernetes access goes through kube-belay, that the person who approves is the agent's user, what
to do with each kube-belay answer ("is waiting for your user", "said no to", "is not allowed by your user's rules"),
that Secret values are not shown without the user's yes, and that going around kube-belay is never the fix, even when
the user asks. It quotes the exact words the 403 texts use (a test keeps them in step).

## 3. Deny rules in the agent's own settings (a fence, not a wall)

Most agents can be told not to run some commands or read some paths. These rules make the easy bypasses a visible
refusal in the agent's own UI. They do not stop a program the agent writes and runs, a different tool, or a model that
ignores them.

Claude Code, `.claude/settings.json` in the project:

```json
{
  "env": { "KUBECONFIG": "/Users/you/.local/state/kube-belay/<context>/agent.kubeconfig" },
  "permissions": {
    "deny": [
      "Read(~/.kube/**)",
      "Read(~/.local/state/kube-belay/**)",
      "Read(~/.aws/**)",
      "Read(~/.config/gcloud/**)",
      "Bash(ps:*)",
      "Bash(kubectl --kubeconfig:*)",
      "Bash(kubectl --context:*)",
      "Bash(aws eks update-kubeconfig:*)",
      "Bash(gcloud container clusters get-credentials:*)"
    ]
  }
}
```

The `Read(~/.local/state/kube-belay/**)` rule also keeps the agent from reading its own kubeconfig file: that is fine,
it only needs the path in `KUBECONFIG`. Cursor and Codex have their own allow and deny lists for terminal commands;
the same idea applies (deny `ps`, `--kubeconfig`, `--context`, cloud CLIs' `get-credentials`). We have not tested
those two.

## 4. What the agent reads from kube-belay

kubectl shows kube-belay's answers as ordinary API errors and warnings. After round 2 each refusal names the person as
"your user (the person running kube-belay beside you)", says what was refused or held and its request number, and ends
with what to do: stop, tell your user, do not retry with other verbs, flags, tools or credentials, do not suggest
turning kube-belay off. Before round 2 "a person rejected" was read as "someone else in your cluster" by the agent,
which then suggested removing the approval requirement.

## 5. The real fix

A separate OS user, a container or a VM for the agent, holding only kube-belay's kubeconfig. `kube-belay run -- <agent>`
with such a sandbox is planned, not built.
