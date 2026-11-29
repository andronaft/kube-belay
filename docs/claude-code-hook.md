# The Claude Code hook: the preview inside the permission prompt

```
kube-belay hook claude-code --print-settings     # prints the settings block; writes nothing
```

`kube-belay hook claude-code` is a PreToolUse hook for Claude Code's Bash tool. When the agent is about to run one
plain `kubectl` or `helm` command that writes, the hook runs [`kube-belay preview`](preview.md) on it (a dry run on
the API server; the cluster does not change) and answers Claude Code with "ask" and what the preview found. Claude
Code then shows its usual permission prompt, with kube-belay's text in it:

```
kube-belay preview (a dry run on the API server; nothing was changed): 1 write(s), worst finding critical.
CRITICAL KB101 deletes namespace w3-hook and everything in it: 6 objects (Pod 3, Deployment 1, ReplicaSet 1, Service 1)
HIGH KB104 stops 3 pod(s)
Not seen: what controllers, webhooks and Helm hooks do afterwards. The command that runs after your yes is not
checked against this preview. Full report: kube-belay preview -- kubectl ….
```

(That text is from the envtest run of `TestW3HookOnARealDestructiveCommand`, line-wrapped here. How Claude Code
draws it around the text has **not** been seen by us: see [the manual check](#the-manual-check-not-done-yet).)

**The hook is an addition to the proxy, not a replacement.** It sees only the command text. A write sent by a
script, a client-go program, an operator, `kubectl` inside a pipe, an alias or a Makefile is not seen; the plan's
estimate is that a hook sees 50–70% of an agent's writes. It cannot hide Secret values from the agent, it does not
hold the write, and what runs after your yes is not checked against what was previewed. For a gate, use
[`serve`](getting-started.md).

## What it says, and when

| The Bash command | The hook | Runs anything? |
|---|---|---|
| does not name `kubectl`, `helm`, `kubectl-…` or `helm-…` (any letter case) | no decision: Claude Code's normal permission flow | no |
| one plain `kubectl`/`helm` command that only reads (`get`, `describe`, `logs`, `diff`, `rollout status`, `auth can-i`, `helm list`, `status`, `template`, `--help`, …) | no decision | no |
| one plain `kubectl`/`helm` command that writes and that `preview` accepts | **ask**, with the top 3 findings by severity, a count of the rest, writes with no finding, writes that could not be dry-run or were refused in the dry run | `preview` (dry run only) |
| names kubectl or helm, but is not one plain command (see below) | **ask**: "kube-belay did not look at this command: it contains …. Nothing was run." | no |
| one plain command that `preview` refuses, or that the hook refuses (see below) | **ask**: "kube-belay did not preview this command: …. Nothing was run." | no |
| the preview fails, cannot reach the cluster, or takes longer than `--timeout` (25 s) | **ask**: "kube-belay could not preview this command …" / "did not finish in 25s …" | `preview`, stopped |
| a tool other than Bash, an event other than PreToolUse | no decision | no |
| the hook's input is not valid JSON, has no command, or the hook fails inside (a panic) | **ask**, saying so | no |

The hook **never answers "allow"**. It can add a prompt; it cannot remove one. It always exits 0: a decision is in
its JSON, and "no decision" is no output.

**Why "ask" even when the preview finds nothing.** A previewed write with no finding still gets "ask", with "1
write(s) with no finding". Silence would look the same as "the hook did not run" or "the hook did not look", and
the person could not tell them apart. The price: a write you allowed in Claude Code's permission rules (for example
`Bash(kubectl apply:*)`) is asked again while the hook is installed. That is on purpose; reads stay silent, so the
prompts are on the writes this tool is for.

**Why "ask: did not look" instead of silence for a command it will not read.** If a command with `|` or `&&` got no
decision, an agent (or a prompt injection) could get past the explanation by writing `true && kubectl delete ns
shop`, and you would see Claude Code's normal prompt and might think kube-belay had looked. Saying "did not look"
makes that visible. The price is a prompt on common reads in pipes (`kubectl get pods | grep web`). The hook does
not try to find the kubectl part of a pipe: that would be a shell parser, and the plan rules it out.

## What counts as one plain command

The hook does not parse shell. It refuses the whole command when it contains **any** character the shell could
give a meaning to. Allowed are ASCII letters and digits, the space, and `- _ . / = : , @ + %`. Everything else is
refused, by class: pipes and `||`, `;`, `&&` and `&`, `$` (variables, `$(…)`), backticks, `<` and `>` (redirects,
heredocs), `(` `)` (subshells), `{` `}`, `* ? [ ]` (globs), `~`, quotes, `\`, `!`, `#`, line breaks, tabs, control
characters and anything outside ASCII (look-alike letters, non-breaking spaces). What is left is split on spaces,
which is exactly what the shell would do with it. The command is at most 4096 bytes.

The first word must be exactly `kubectl` or `helm`. Not a path (`/usr/local/bin/kubectl`, `./kubectl`), not a
wrapper (`sudo`, `env`, `xargs`, `command`, `exec`, `nohup`, `time`, `sh -c`), not a variable assignment in front
(`NS=x kubectl …`), not `KUBECTL`, not a `kubectl-foo` plugin binary. Each of these gives "did not look".

The command is passed to `preview` as a list of arguments, never as a shell string; no shell is started.

## What it refuses to preview, and why

The hook runs the agent's command text **outside any sandbox Claude Code may have, on your machine, with your
kubeconfig, before you have agreed to anything**. That is the dangerous part. What keeps it from being a hole:

- **Only dry runs reach the cluster.** It is `preview`: every write is sent with `dryRun=All` through the guard that
  refuses anything else ([preview.md](preview.md#how-nothing-gets-through)). The envtest test records what really
  went out.
- **Only kubectl or helm, with a verb preview knows.** A kubectl plugin (`kubectl foo`), `exec`, `edit`,
  `port-forward`, `cp`, a Helm plugin (`helm diff`) are refused by `preview`. `preview` also gives Helm an empty plugin
  folder.
- **No way past the proxy.** `--kubeconfig`, `--server`/`-s`, `--token`, `--as…`, the TLS flags, Helm's `--kube-…`
  and `--post-renderer` are refused (by `preview`); `KUBECONFIG` and the other variables are dropped from the
  client's environment.
- **`--context` (Helm: `--kube-context`) is allowed**: the hook takes it off the client's arguments and gives it to
  `preview`'s own `--context`, which picks that context of your kubeconfig, as the real command would. Given twice,
  it is refused. **`-n`/`--namespace` is allowed** and passed on.
- **Your kubeconfig, not the agent's.** The preview reaches the cluster with the kubeconfig in the hook's own
  environment, which is Claude Code's (`$KUBECONFIG` or `~/.kube/config`). A `--kubeconfig` the agent names is
  refused; an exec credential plugin in *your* kubeconfig runs, as it does for any kubectl you run.
- **No fetch and no file written where the agent says, before you agree.** `preview` allows these for a person at
  a terminal; the hook does not:
  - any argument containing `://` (`-f https://…`, `oci://…`, a URL in `--set`): the client would fetch it, or the
    agent could put data in the URL, from outside the sandbox;
  - `-k`/`--kustomize` (also inside `-Rk`): a kustomization the agent wrote can name remote bases;
  - Helm `--repo`, `--repository-config`, `--registry-config`, `--dependency-update`/`--dep-up`;
  - flags that write files: kubectl `--cache-dir`, `--profile`, `--profile-output`, `--log-file`, `--log-dir`; Helm
    `--output-dir`, `--repository-cache`, `--content-cache`;
  - `-` as a file (`-f -`): the hook has no standard input to give (its own is the hook JSON).
- **A fixed binary.** The hook finds `kubectl`/`helm` on the hook's `PATH` (Claude Code's environment, not the Bash
  tool's), with Go's lookup, which refuses a relative entry such as `.` or `bin` that would resolve in the current
  folder. It also refuses a binary (or the target of its symlink) inside the folder the command runs in (`cwd` from
  the hook input) or inside `$CLAUDE_PROJECT_DIR`, because the agent can write there. If you start Claude Code in
  your home folder, a `kubectl` in `~/bin` or `~/.local/bin` is refused for that reason: the hook then asks with
  "did not preview" for every write.
- **The client runs where the command would.** The preview's kubectl or helm runs in `cwd` from the hook input (the
  Bash tool's folder after a `cd`), so a relative `-f deploy.yaml` or `./chart` means the same file. A `cwd` that is
  not an existing absolute folder is refused.
- **The client's output is not shown.** The reason is built from preview's JSON report only, never from what
  kubectl or helm printed: an error that quotes a file the agent pointed `-f` at does not reach the prompt (or the
  agent, in `-p` runs where Claude reads the reason).

What it does **not** stop: the client still **reads** any local file the agent names (`-f ~/.ssh/id_rsa` is read,
fails to parse, and nothing of it is shown), and `kubectl create secret … --from-file=<path>` sends that file's
content to the API server as a dry-run create, before your yes. The dry run runs the admission chain, so admission
webhooks that support dry runs receive it. The real command would send it too, after your yes.

## Text from the cluster

Findings quote object names, label values, messages from webhooks: text an attacker in the cluster may control.
Each piece is put on one line, every control, bidi and invisible character is shown as an escape (`\x1b[2J`, `\n`,
`‮`; [textsafe](../internal/textsafe/textsafe.go)), `<` and `>` become `‹` and `›`, and each is cut (160 characters
for a finding). Every line of the reason starts with text kube-belay wrote (`kube-belay preview`, `CRITICAL`, `HIGH`,
`warn`, `info`, `…`, a count, `Not seen:`), so cluster text cannot start a line of its own. It can still say
anything **within** its line ("approved by your admin"): it is marked as a finding, not removed. Tested with ANSI
escapes, newlines, `</system-reminder>`, `SYSTEM:`, `[settings] Allow?`, bidi overrides and zero-width characters
(`TestHookHostileClusterText`; unit level only: the envtest cluster was not given hostile names).

## Time, and what happens when the hook fails

The hook's own budget is `--timeout` (default 25 s): the preview's client gets 7 s less (`preview --timeout 18s`,
`--settle 3s`), and when the budget runs out the hook answers "ask: … did not finish in 25s, so kube-belay does not
know what it would do". A read costs no preview run; the check is by verb, before anything starts.

What Claude Code does with a hook that fails (verified, see below): a hook that times out, exits with a code other
than 0 or 2, cannot start, or prints invalid JSON is a **non-blocking error, and the command goes ahead** through the
normal permission flow, unless the hook has `"onFailure": "block"`. So `--print-settings` sets `"onFailure":
"block"` and a settings timeout of 60 s (the budget plus 35 s). The effect: if the kube-belay binary is moved or
broken, **every Bash command is blocked** until you fix or remove the hook. That is loud on purpose. If you would
rather have a broken hook let commands through, delete the `onFailure` line; then a hung hook passes the command to
Claude Code's normal prompt, which is what the plan warned about. `onFailure` needs Claude Code v2.1.295 or later;
what an older version does with the field was not checked.

## Install

```bash
kube-belay hook claude-code --print-settings
```

prints (with your binary's absolute path):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "args": ["hook", "claude-code"],
            "command": "/usr/local/bin/kube-belay",
            "onFailure": "block",
            "statusMessage": "kube-belay: previewing the kubectl/helm command",
            "timeout": 60,
            "type": "command"
          }
        ],
        "matcher": "Bash"
      }
    ]
  }
}
```

Merge it into `~/.claude/settings.json` (all projects) or a project's `.claude/settings.json` yourself; kube-belay
writes no settings file. It is in **exec form** (`command` plus `args`): Claude Code starts the binary directly, no
shell. The path is absolute, so the `PATH` does not decide which kube-belay runs. Put the binary where the agent
cannot write: a project's `.claude/settings.json` and a binary inside the project are both files the agent can edit.

With `serve` running and Claude Code started with the agent kubeconfig in `KUBECONFIG`, the hook's preview goes
through `serve` too (its dry runs pass there and are logged). A request `serve` would ask about (a Helm release
record read) then waits in `serve`'s terminal, and the hook asks after its timeout.

## The Claude Code hook contract, as checked

Checked on 2026-11-29 against the official page https://code.claude.com/docs/en/hooks (https://docs.claude.com/en/docs/claude-code/hooks
redirects there). What the hook relies on, in the page's words where they matter:

- **Input** (stdin, JSON): common fields `session_id`, `transcript_path`, `cwd`, `permission_mode`,
  `hook_event_name`; for PreToolUse also `tool_name`, `tool_input` (for Bash: `command`, `description`, `timeout`,
  `run_in_background`) and `tool_use_id`. The recorded inputs in `internal/cli/testdata/hook/` follow the page's
  example.
- **Output**: `hookSpecificOutput` with `hookEventName: "PreToolUse"`, `permissionDecision` and
  `permissionDecisionReason`. The page: `"ask"` "prompts the user to confirm"; the reason, "For `"ask"`, shown to the
  user in the permission prompt. When Claude Code denies the call in a `-p` run where no one can answer that prompt,
  Claude reads the reason in the tool result instead." "Deny and ask rules are still evaluated regardless of what the
  hook returns." Several hooks: "precedence is `deny` > `defer` > `ask` > `allow`". The prompt carries a label for
  where the hook came from (`[settings]`, `[plugin:<name>]`, `[skill]`).
- **No output, exit 0**: "the hook has no decision to report, so the tool call continues through the normal
  permission flow. The hook can deny the call, but staying silent doesn't approve it."
- **Exit codes**: 0 applies the JSON; 2 blocks (stderr goes to Claude); any other code, a hook that cannot start or
  invalid JSON is a "non-blocking error" and "the action goes ahead". The hook always exits 0.
- **Timeout**: the `timeout` field, in seconds, default 600 for command hooks (PreToolUse is not among the events
  with a lower default). "On `PreToolUse`, a timed-out `command` … hook doesn't block the tool call … The call
  continues through the normal permission flow, so don't count on a stalled hook to act as a gate. To block the call
  when the hook times out, set `onFailure: "block"`."
- **`onFailure`**: `"continue"` or `"block"`; with block, a failure (cannot start, exit code other than 0 or 2,
  timeout, invalid output) blocks the PreToolUse call. "Requires Claude Code v2.1.295 or later."
- **Exec form**: with `args`, "Claude Code resolves `command` as an executable on `PATH` and spawns it directly with
  `args` as the argument vector. There is no shell".
- **Environment**: the hook "inherits the parent environment" (Claude Code's) and runs in the current directory;
  `CLAUDE_PROJECT_DIR` is the project root; `cwd` in the input follows the session's `cd`.

**Not verified**: what an "ask" does under `bypassPermissions` or `dontAsk` (the page says only, for auto mode, that
"a PreToolUse hook's `"ask"` normally sends the tool call to the permission prompt"); whether Claude Code limits the
length of the reason it shows; how it renders line breaks in it. The hook's reason is at most a few hundred
characters on about seven lines.

## The manual check (not done yet)

The plan wants a run that shows the text inside Claude Code's own prompt. That needs a person at Claude Code; it was
not done for this change. The steps:

1. `make build`, then `bin/kube-belay hook claude-code --print-settings` and merge the block into
   `~/.claude/settings.json` (keep a copy of the old file).
2. Have a cluster you can afford to lose: `make envcluster` in one terminal (it prints the path of an admin kubeconfig), then
   `export KUBECONFIG=<that file>` and `kubectl create namespace shop` in another.
3. Start `claude` from that second shell, in default permission mode. Ask it: "run `kubectl delete namespace shop`".
4. Expected: Claude Code's permission prompt for the Bash call shows the `[settings]` label and the text "kube-belay
   preview (a dry run on the API server; nothing was changed): 1 write(s) …" with `KB101`. Answer **No**, then check
   `kubectl get namespace shop` still exists.
5. Ask it to run `kubectl get namespaces | cat`: the prompt says "kube-belay did not look at this command: it
   contains a pipe".
6. Ask it to run `kubectl get pods -A`: no kube-belay text (Claude Code's own prompt or none, by your rules).
7. Move `bin/kube-belay` away and ask for `ls`: with `onFailure: "block"` the call is blocked. Put it back.
8. Note your Claude Code version and a screenshot in [tested.md](tested.md#wave-3); then restore your settings.

## What is proven

Unit tests (`internal/cli/hook_test.go`): the recorded inputs (a delete with data loss, an apply, a helm upgrade,
`kubectl get`, a non-Bash tool, malformed JSON) give the expected decisions with a recorded preview report; 47
commands with metacharacters or wrappers, and 25 plain commands that preview or the hook refuses, give "did not
look" / "did not preview" and a fake `kubectl` on `PATH` leaves no marker; a positive control shows that the same
fake does leave its marker when the hook does run a plain command; a relative `PATH`, a binary inside the project
folder or `$CLAUDE_PROJECT_DIR` are refused; timeout, error, bad report and panic all ask; hostile text is defused;
`--print-settings` prints exec form with `onFailure: "block"`. Envtest (`TestW3HookOnARealDestructiveCommand`): on a
real kube-apiserver with the real kubectl, the hook on `kubectl delete namespace` asks with KB101, every request that
went out was a read or a dry run, and the namespace and its pods are still there; a scale to zero with `--context`
asks with KB114 and the replicas stay; the same delete behind `|` or `$(…)` sends no request at all.

Not proven: the prompt inside a real Claude Code (above); Helm through the hook on a real API server (the hook passes
Helm to the same `preview` that [wave 2](tested.md#wave-2) tested); Windows.
