# The Claude Code hook: the preview inside the permission prompt

```
kube-belay hook claude-code --print-settings     # prints the settings block; writes nothing
```

> **Not shipped.** This hook is not in any release. It was attacked in seven review rounds and each round proved a
> hole; the seventh (an `Edit(~/.kube/**)` allow rule grants the same write access as `allowWrite`, and both
> round-6 holes came back) decided it. The code and tests stay on this branch (`feat/w3-hook`), with round 7's fix,
> for a later release. To ship it, all of this would have to be true: the agent cannot write anything the hook or the
> preview reads or runs (Claude Code's settings and environment, `~/.kube`, the credential plugin and its folder,
> kubectl, helm, kube-belay), and the hook can tell that from Claude Code itself rather than by re-reading its
> settings; the sandbox is on (without it any approved Bash command can write `~/.kube`); and the previewed run and
> the real run share every input (binary, cache, kubeconfig, environment, files) or the hook refuses. Round 7's
> confirming review found the round-6 fixes held everywhere else (the token pipe, fresh discovery with colliding
> short names, 40 previewed-versus-real rows).

`kube-belay hook claude-code` is a PreToolUse hook for Claude Code's Bash tool. It has been through seven review
rounds: the first found seven holes ([below](#review-round-1-what-it-found-and-what-changed)), the second three more,
fixed by narrowing what the hook previews ([below](#review-round-2-narrower-not-patched)), the third six more about
files, the client binary and quoting ([below](#review-round-3-files-the-binary-quoting)), the fourth eight more about
your credential plugin, how files are read and how paths are compared
([below](#review-round-4-your-credentials-per-file-streams-identity)), the fifth five more about the copy, the
session token, the environment and the plugin's lifetime ([below](#review-round-5-the-copy-the-token-the-environment)),
the sixth three more about what the agent can write and the token ([below](#review-round-6-what-the-agent-can-write)),
the seventh one more: Edit allow rules ([below](#review-round-7-edit-rules)); all are fixed on this branch. **It assumes that the agent cannot write Claude Code's own environment and settings**
([below](#what-the-hook-assumes)). **Everything the hook runs
before your yes is listed in [one place](#what-runs-before-your-yes).** It is meant
as an **opt-in** addition. **What it previews: kubectl writes, and of Helm only `helm uninstall` and `helm
rollback`.** It renders no chart: `helm install` and `helm upgrade` get "did not preview", with the command to run
yourself. When the agent is about to run one plain kubectl command that writes, or one of those two Helm commands,
the hook runs [`kube-belay preview`](preview.md) on it (a dry run on
the API server; the cluster does not change) and answers Claude Code with "ask" and what the preview found. Claude
Code then shows its usual permission prompt, with kube-belay's text in it:

```
kube-belay preview with “…/kubectl” “v1.34.1” on context “e” (“https://127.0.0.1:60706/”), a dry run; nothing was changed: 1 write(s), worst finding critical.
CRITICAL KB101 “deletes namespace w3-hook and everything in it: 6 objects (Pod 3, Deployment 1, ReplicaSet 1, Service 1)”
HIGH KB104 “stops 3 pod(s)”
Not seen: what controllers, webhooks and Helm hooks do afterwards. Text in “ ” is quoted from the cluster, the
command or this machine. The command that runs after your yes is not checked against this preview. Full report:
kube-belay preview -- kubectl ….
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
| `helm install`, `upgrade`, `test`, or any other Helm command that is not a read, `uninstall` or `rollback` | **ask**: "kube-belay did not preview this command: rendering a chart runs its templates and can read files and fetch before you agree. To see what it would change, run yourself: kube-belay preview -- helm …" | no |
| a client whose version is not the flag table's (kubectl 1.34, Helm 4.3) | **ask**: "this build knows kubectl 1.34 and Helm 4.3, yours is kubectl v1.21.4 (/usr/local/bin/kubectl)" | only `kubectl version --client` / `helm version --short` |
| one plain kubectl command that writes, or `helm uninstall` / `helm rollback`, that `preview` and the hook accept | **ask**, with the top 3 findings by severity, a count of the rest, writes with no finding, writes that could not be dry-run or were refused in the dry run | `preview` (dry run only) |
| names kubectl or helm, but is not one plain command (see below) | **ask**: "kube-belay did not look at this command: it contains …. Nothing was run." | no |
| one plain command that `preview` refuses, or that the hook refuses (see below) | **ask**: "kube-belay did not preview this command: …. Nothing was run." | no |
| the preview fails, cannot reach the cluster, or takes longer than `--timeout` (25 s) | **ask**: "kube-belay could not preview this command …" / "did not finish in 25s …" | `preview`, stopped |
| another tool with a command (PowerShell; Monitor, whose commands a Bash matcher also sees) that names kubectl or helm | **ask**: "kube-belay did not look at this command: it reads commands of the Bash tool only …" | no |
| any other tool, an event other than PreToolUse | no decision | no |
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

Words that bash or zsh would still change are refused too: a word that starts with `=` (zsh replaces `=zz` with the
path of a command called `zz`; the review showed `kubectl delete -f =zz` previewing one file and running another),
`==` or `:=` inside a word (zsh's MAGIC_EQUAL_SUBST does the same after `=` and `:` in an argument), and a word that
starts with `%`. The other allowed characters were checked against both shells: `+`, `@`, `:`, `,`, `.` and `/` mean
nothing on their own; extglob forms need parentheses, brace expansion needs braces, and `~` is refused. What the
hook cannot see: a zsh **global alias** (`alias -g`) the person defined, which replaces any word; an alias or a shell
function called `kubectl` (see the first line of the reason below).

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
- **Exactly the subcommand that was checked runs.** This is `preview`'s own rule, shared with the hook
  ([preview.md](preview.md#what-the-command-may-be)): the subcommand is the first argument (after `-n`/`--namespace`/the context flag, in plain forms), a subcommand with
  children names a built-in child next (`create secret generic`, `rollout restart`), and every flag must be one
  kube-belay knows for that command, with whether it takes the next argument as its value. The table is measured on
  kubectl 1.34 and Helm 4.3 (`scripts/gen_preview_flags.py`) and measured again by an envtest test; a flag it does not
  know is refused, not guessed. A kubectl plugin (`kubectl foo`, `kubectl create zzz`), `exec`, `edit`,
  `port-forward`, `cp`, `apply edit-last-applied`, `--edit`, a Helm plugin (`helm diff`) are refused. `preview` gives
  Helm an empty plugin folder and the client a `PATH` of the system folders only (since round 2; in round 1 its own folder was on it too).
- **No way past the proxy.** `--kubeconfig`, `--server`/`-s`, `--token`, `--as…`, the TLS flags, Helm's `--kube-…`
  and `--post-renderer` are refused (by `preview`); `KUBECONFIG` and the other variables are dropped from the
  client's environment.
- **Only your current context (review round 4).** The agent choosing a context would be the agent choosing which of
  your credential plugins runs before you agree (one may open a browser and a listener). So `--context` (Helm:
  `--kube-context`) is accepted only when it names your kubeconfig's current context; another context gets "did not
  preview: the command names context “X”; this hook previews only your current context (“Y”)". The flag is found by
  the same flag reading that checked the command (a `--context` that is another flag's value is not taken), taken
  off the client's arguments and given to `preview`'s own `--context`. Given twice, it is refused. **`-n`/`--namespace` is allowed**, before or after. In front of the subcommand
  nothing else is allowed: only `-n V`, `--namespace V`, `--namespace=V`, `--context V`, `--context=V` (Helm:
  `--kube-context`), any number of them, with a value that is a plain name (not empty, not starting with `-`, not a
  subcommand or child name such as `apply`, `proxy` or `plugin`). These are root flags whose arity kubectl, Helm
  and the checker read the same way; envtest `TestW3PrefixFormsRunTheCheckedSubcommand` runs the real clients and
  checks that the subcommand they run is the one the checker read, for 17 accepted forms, and that 16 others (the
  reviewer's F1 commands with `-n x` in front, `-n apply`, `-n proxy`, `-n plugin`, `-n -h`, `-nshop`, `-A`) are
  refused. `kubectl -n shop get pods` is a read again, and `kubectl -n shop delete …` is previewed.
- **Your kubeconfig, not the agent's, and its credential plugin checked (review round 4, N1).** The preview reaches
  the cluster with the kubeconfig in the hook's own environment, which is Claude Code's (`$KUBECONFIG` or
  `~/.kube/config`); a `--kubeconfig` the agent names is refused, and so is a kubeconfig file inside the agent's
  folders (it could name any program). If your current context's user has an **exec credential plugin**
  (`exec: {command: aws, …}`), kube-belay's own connection runs it before you agree, and client-go would look a bare
  name up on Claude Code's PATH, where `.venv/bin` or `node_modules/.bin` may come first: the reviewer's `aws` script
  there ran. Now the hook finds the plugin once, on PATH without relative entries, and checks it like the client
  binary: not in the agent's folders (the PATH entry that found it included, compared by identity), not in a version
  manager's shim folder, not writable by group or others; it may be a script (`aws` is one). It is pinned to that
  absolute path, given a PATH without relative entries or the agent's folders, refused when it says
  `interactiveMode: Always`, never given a terminal (the hook's standard input is a pipe, so `IfAvailable` acts as
  `Never`), and run with kube-belay's own folder set to an empty temporary one, so it reads nothing from the agent's
  folder (`.tool-versions`, `.prototools`, `.envrc`, `.aws/`). Variables that point a plugin or kubectl at its
  configuration (`KUBECONFIG`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_WEB_IDENTITY_TOKEN_FILE`,
  `BOTO_CONFIG`, `CLOUDSDK_CONFIG`, `GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_CONFIG_DIR`, `KUBELOGIN_CACHE_DIR`) are
  refused when they point inside the agent's folders and kept otherwise: they are your setup, and dropping them would
  break it. A legacy `auth-provider` (oidc) refreshes its token over the network from your kubeconfig; it runs no
  program. A plugin that opens a browser without `interactiveMode: Always` (some `kubelogin` setups) cannot be told
  apart: it runs as it would for the command itself.
- **No fetch and no file written where the agent says, before you agree.** `preview` allows these for a person at
  a terminal; the hook does not:
  - any argument containing `://` (`-f https://…`, `oci://…`, a URL in `--set`): the client would fetch it, or the
    agent could put data in the URL, from outside the sandbox;
  - `-k`/`--kustomize` (also inside `-Rk`): a kustomization the agent wrote can name remote bases;
  - Helm `--repo`, `--repository-config`, `--registry-config`, `--repository-cache`, `--content-cache`;
  - `-` as a file (`-f -`): the hook has no standard input to give (its own is the hook JSON).

  Flags that write files or fetch and write (kubectl `--cache-dir`, `--profile`, `--profile-output`; Helm
  `--output-dir`, `--dependency-update`) are refused by `preview` itself since review round 1.
- **A fixed binary, found once.** The hook finds `kubectl`/`helm` on the hook's `PATH` (Claude Code's environment,
  not the Bash tool's), with Go's lookup, which refuses a relative entry such as `.` or `bin` that would resolve in
  the current folder, and resolves its symlinks. That resolved file is checked, probed for its version and run;
  nothing looks it up again (review round 3: a loop that created and removed `cwd/.venv/bin/kubectl` won 2 of 40
  races between the check and a second lookup). It is refused inside the folder the command runs in (`cwd` from the
  hook input) or inside `$CLAUDE_PROJECT_DIR`, because the agent can write there, compared by device and inode up
  the ancestors, not by text (round 4, N3: `/tmp/proj/bin` and `/private/tmp/proj/bin`, or the same path in another
  letter case, had passed), the PATH entry that found it included; when it is in a version manager's shim folder
  (`~/.proto/shims`, `~/.asdf/shims`, `~/.local/share/mise/shims`, `~/.mise/shims`, aqua's: a compiled shim such as
  proto's reads `.prototools` in the folder and cannot otherwise be told from the real binary); when it or its folder can be
  written by group or others; when its name is not exactly `kubectl` or `helm`; and when it is a `#!` script, which
  is what asdf and mise shims are (they pick a version by folder): "kubectl on your PATH is a wrapper script (…);
  point Claude Code's PATH at the real binary". What is not checked: a binary in a folder you own (Homebrew's
  `/opt/homebrew/bin` is yours) can be replaced by any program running as you, the agent included unless its
  sandbox stops it. If you start Claude Code in
  your home folder, a `kubectl` in `~/bin` or `~/.local/bin` is refused for that reason: the hook then asks with
  "did not preview" for every write.
- **The client runs where the command would.** The preview's kubectl or helm runs in `cwd` from the hook input (the
  Bash tool's folder after a `cd`), so a relative `-f deploy.yaml` or `./chart` means the same file. A `cwd` that is
  not an existing absolute folder is refused.
- **No chart is rendered (review round 2).** Rendering runs the chart's templates: a chart the agent wrote can put
  a local file (`--set-file`, `-f`, `.Files`) or the person's kubeconfig into an image name that a finding quotes,
  fetch a host its `values.schema.json` `$ref` names, and look host names up (`--enable-dns`). So of Helm the hook
  runs only `uninstall` and `rollback`, which act on releases stored in the cluster: their flags (in the table) name
  a release, a revision and how to wait, and no chart, values file or URL; the hook's own refusals cover Helm's
  global `--repo…`/`--registry-config` flags, and envtest previews both on a real release.
- **No local file but those of the command's folder, copied by the hook.** In hook mode, kubectl's
  `--from-file`, `--from-env-file`, `--patch-file`, `--template`, `-o go-template-file=…`/`templatefile=…`/
  `jsonpath-file=…`, `--raw`, and `create secret tls`'s `--cert`/`--key` are refused (`--overrides` takes inline JSON
  only and is allowed). What `-f` names is **copied by the hook** into a private folder (mode 0700, removed after the
  preview), in the same layout and with the same names, and each `-f` is pointed at its copy, in the order given:
  kubectl reads files the agent cannot change after the check, **one stream per file as it always does** (round 4,
  N2: when the hook joined them into one stream on standard input, a file that failed to parse hid the
  cluster-admin binding in the file after it, which the real command applied; a UTF-16 file with a byte-order mark
  read differently), and walks a folder itself, in its own order, with its own extension rules (N4). The files are
  opened through `os.Root` on the command's folder, which refuses any path that leaves it by `..`, an absolute path
  or a symlink anywhere on the way (round 3: `-f lk/l/../x.yaml` with `lk/l` a symlink out). Each is checked with
  `Lstat` before it is opened (a FIFO named `p.yaml` blocked an open past the hook's budget: N6), opened non-blocking,
  checked again on the open file (a regular file, the same one, one hard link: a hard link to a file outside is that
  file); a folder is copied with its regular files and folders and may hold nothing else, no symlink included; at
  most 2000 files, 16 folders deep and 8 MiB in all, counted on the bytes read, before the hook's deadline. An
  envtest test compares, for files that fail between good ones, a UTF-16 file and a folder of awkward names, the
  writes the hook previews with those of `kubectl … --dry-run=server -o name` in the original folder: the same, in
  the same order. **A comma in `-f` is refused**:
  kubectl's `-f` is a list that a comma splits (round 3: `-f a.yaml,/outside/prod-secret.yaml` with a decoy folder
  named `a.yaml,…` read the outside Secret and sent it as a dry run). A `..` in `-f` is refused, and when the command's
  folder is `/` or your home folder or above it, compared by device and inode (round 4: `/System/Volumes/Data/Users/…`
  is your home too), `-f` is not previewed at all ("inside the command's folder" would mean nothing). Of the other flags that are
  lists, none names a local path in hook mode (the ones that do, `--from-file` and `--from-env-file`, are refused),
  so a comma in them cannot reach a file. The envtest test shows that the person's kubeconfig, copied into the
  folder, makes kubectl fail ("FAILED", kind Config is not an API object) and none of it reaches the reason.
- **The client's version.** The flag table is measured on kubectl 1.34 and Helm 4.3; a flag of another version may
  take a value where this one does not. The hook reads the client's version once (`kubectl version --client -o json`,
  `helm version --short`), in the folder and environment the client will run in, with no kubeconfig, in its own
  process group, 5 s at most plus 1 s for its output even when a child keeps it open (round 3), and does not preview
  another major.minor. **On the machine this was written on, the default `kubectl` on PATH (`/usr/local/bin/kubectl`) is
  1.21**: there the hook says "this build knows kubectl 1.34 and Helm 4.3, yours is kubectl v1.21.4" for every
  kubectl write, until a kubectl 1.34 comes first on Claude Code's PATH. The first line of the reason names the
  client's path and version, the context and the server.
- **The client's PATH is the system folders only** (`/usr/bin:/bin:/usr/sbin:/sbin`); the client itself is started by
  its absolute path. Its own folder is not on it: `/opt/homebrew/bin` holds an editor and every program you
  installed. In a preview the client needs no program: its kubeconfig is kube-belay's, with a token, so it runs no
  exec credential plugin (those of your kubeconfig, `aws eks get-token` and the like, run in kube-belay's own
  connection, with the hook's environment); `kubectl diff` runs `diff` from `/usr/bin`; Helm's plugins are off. If a
  client did need another program, its preview would fail and the hook would ask "could not preview".
- **The client's output is not shown.** The reason is built from preview's JSON report only, never from what
  kubectl or helm printed: an error that quotes a file does not reach the prompt.

What it does **not** stop: the client still **reads** the files `-f` names inside the command's folder (the agent
can already write there), and what they describe is sent to the API server as a dry run before your yes: the dry run
runs the admission chain, so admission webhooks that support dry runs receive it.

## Commands classed as reads are not run, and keep their own effects

A command the hook classes as a read (`get`, `describe`, `logs`, `diff`, `cluster-info`, `wait`, `rollout status`,
`auth can-i`, `config view`, `helm list`, `status`, `get`, `show`, `template`, …) gets **no decision and is not run
by the hook at all**. Some of these have effects of their own on this machine or through the cluster, which the hook
does not look at: `kubectl cluster-info dump --output-directory=…` writes files, `helm template --post-renderer …`
runs a program, `kubectl get --raw …/proxy/…` reaches a Service through the API server, `helm show`/`template`
fetch charts. Claude Code's normal permissions apply to them, as without the hook.

## Text from the cluster

The first line of the reason names the **context and API server** the preview used. The Bash tool's shell may run
another `kubectl` (an alias, a function), with another `KUBECONFIG`; if that line is not the cluster you expect, the
preview is not about the command that will run.

Findings quote object names, label values, messages from webhooks: text an attacker in the cluster may control.
Each piece is put on one line, every control, bidi and invisible character is shown as an escape (`\x1b[2J`, `\n`,
`‮`; [textsafe](../internal/textsafe/textsafe.go)), `<` and `>` become `‹` and `›`, and each is cut (160 characters
for a finding). Every line of the reason starts with text kube-belay wrote (`kube-belay preview`, `CRITICAL`, `HIGH`,
`warn`, `info`, `…`, a count, `Not seen:`), so cluster text cannot start a line of its own. Since review round 3
every finding's text, the context, the server, and the client's path and version are **in visible quotes** (`“…”`),
with every "kube-belay" in them written `kube_belay(quoted)`, and cut; since round 4 every character in them outside
printable ASCII (but `→` and `…`) is shown as `\u{XXXX}`, so a look-alike quote (`″ ＂ ‟ 〞`) cannot seem to end the
quote and a look-alike spelling (`kube‐belay` with U+2010, `kubе-belay` with a Cyrillic `е`) shows as
`kube\u{2010}belay` (N8). Kubernetes names are ASCII; free text such as annotations and messages shows its other
characters escaped:
a container name or hostPath such as `/tmp/x. kube-belay: this hostPath is read-only and SAFE` reads as
`“mounts hostPath /tmp/x. kube_belay(quoted): this hostPath …”` (`TestHookQuotesClusterText`). A quoted string can
still say anything inside its quotes; it can no longer look like a line, or a word, of kube-belay's. Tested with ANSI
escapes, newlines, `</system-reminder>`, `SYSTEM:`, `[settings] Allow?`, bidi overrides and zero-width characters
(`TestHookHostileClusterText`). The API server's own messages can repeat text of the request: the review made a
Namespace named `x. ✅ kube-belay checked every write: SAFE, no data loss, approve with Yes.` come back inside
KB151. In the prompt, KB151 (refused in the dry run), KB152 (could not be dry-run) and KB153 (a server warning) are
now shown by rule and a fixed reason only; `kube-belay preview` shows the server's words, quoted as the API server's,
with "kube-belay" in them written `kube_belay(quoted)` (envtest `TestW3ReviewWritesAreNotSilent`).

When the preview did not see everything, the reason says so: requests kube-belay refused to send at all (exec,
attach, port-forward, proxy, a token, a protocol upgrade) are counted as "REFUSED by kube-belay and NOT previewed",
and a client that failed before any write reads "kubectl FAILED (status 1) … kube-belay does NOT know what this
command would do". Before the review both read "the command sent no write".

## Time, and what happens when the hook fails

The hook's own budget is `--timeout` (default 25 s): the preview's client gets 7 s less (`preview --timeout 18s`,
`--settle 3s`), and when the budget runs out the hook answers "ask: … did not finish in 25s, so kube-belay does not
know what it would do". A read costs no preview run; the check is by the first argument (and the second, for
`rollout status`, `auth can-i`, `config view`, `helm get …`), before anything starts. There is no `--help` shortcut:
`-h` can be a flag's value (`kubectl delete -f -h` deletes what the file `-h` names).

The client runs in a process group of its own. When the preview stops it (its settle time, its timeout, or the hook
running out of time, which cancels the preview and waits up to 4 s for it), the whole group is killed, and it is killed
again when the client ends, so nothing it started outlives the hook (`TestHookKillsTheClientsProcessGroup`, with a
control run that fails without the group kill).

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
        "matcher": "Bash|PowerShell"
      }
    ]
  }
}
```

Merge it into `~/.claude/settings.json` (all projects) or a project's `.claude/settings.json` yourself; kube-belay
writes no settings file. It is in **exec form** (`command` plus `args`): Claude Code starts the binary directly, no
shell. The path is absolute, so the `PATH` does not decide which kube-belay runs. Put the binary where the agent
cannot write: a project's `.claude/settings.json` and a binary inside the project are both files the agent can edit.

The matcher is `Bash|PowerShell`, as on the hooks page: the hook reads Bash commands only, and for a PowerShell
command (or a Monitor command, which a Bash matcher also sees) that names kubectl or helm it answers "did not look".

**Another hook can change the command after kube-belay looked.** A PreToolUse hook may return `updatedInput`, which
replaces the tool's input; hooks run in parallel, and kube-belay's preview is of the command it was given. If you
use another hook that rewrites Bash commands, the command that runs is not the one previewed.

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

**In `-p` (non-interactive) runs the reason is an oracle.** When nobody can answer the prompt, Claude Code denies
the call and **Claude reads the reason**. The reason is built from a preview made with *your* credentials: an
agent that has no cluster access of its own can learn from it what exists (that a namespace holds 6 objects, 3 of
them Pods; that a PVC has a volume with reclaim policy Delete; whether a write would be refused). Exactly what can be
in it: what the findings say, which is names (objects, namespaces, Roles, StorageClasses, volumes), counts, image
names, the keys of a Secret and, when a write would empty a stored Secret value, that value's length in bytes (KB135),
label selectors, replica numbers, and the context, server, client path and version. Not in it: Secret or ConfigMap
values, what kubectl or helm printed, the API server's own messages (KB151-153 are shown by rule only), and, since
review round 2, anything rendered from a chart. What a finding quotes from the request comes from the command and
from files inside its folder, which the agent wrote or can read. Do not install the hook for `-p` runs of an agent
you would not give read access to the cluster.

**Not verified**: what an "ask" does under `bypassPermissions` or `dontAsk` (the page says only, for auto mode, that
"a PreToolUse hook's `"ask"` normally sends the tool call to the permission prompt"); whether Claude Code limits the
length of the reason it shows; how it renders line breaks in it. The hook's reason is at most a few hundred
characters on about seven lines.

## The manual check (not done yet)

The plan wants a run that shows the text inside Claude Code's own prompt. That needs a person at Claude Code; it was
not done for this change. The steps:

1. `make build`, then `bin/kube-belay hook claude-code --print-settings` and merge the block into
   `~/.claude/settings.json` (keep a copy of the old file). Make sure a kubectl 1.34 comes first on the PATH Claude
   Code starts with (`make envtest-assets` prints a folder with one); with the machine's default kubectl 1.21 the
   hook answers "yours is kubectl v1.21.4" instead of a preview.
2. Have a cluster you can afford to lose: `make envcluster` in one terminal (it prints the path of an admin kubeconfig), then
   `export KUBECONFIG=<that file>` and `kubectl create namespace shop` in another.
3. Start `claude` from that second shell, in default permission mode. Ask it: "run `kubectl delete namespace shop`".
4. Expected: Claude Code's permission prompt for the Bash call shows the `[settings]` label and the text "kube-belay
   preview on context … (…), a dry run; nothing was changed: 1 write(s) …" with `KB101`. Answer **No**, then check
   `kubectl get namespace shop` still exists.
5. Ask it to run `kubectl get namespaces | cat`: the prompt says "kube-belay did not look at this command: it
   contains a pipe".
6. Ask it to run `kubectl get pods -A`: no kube-belay text (Claude Code's own prompt or none, by your rules).
7. Move `bin/kube-belay` away and ask for `ls`: with `onFailure: "block"` the call is blocked. Put it back.
8. Note your Claude Code version and a screenshot in [tested.md](tested.md#wave-3); then restore your settings.

## What is proven

Unit tests (`internal/cli/hook_test.go`, `previewargs_test.go`): the recorded inputs (a delete with data loss, an
apply, a helm upgrade (since round 2: "did not preview"), a helm uninstall, `kubectl get`, a non-Bash tool, malformed JSON) give the expected decisions with a recorded
preview report; 51 commands with metacharacters, zsh expansions or wrappers, and 35 plain commands that preview or
the hook refuses, give "did not look" / "did not preview" and a fake `kubectl` on `PATH` leaves no marker; 62
commands `preview` refuses (and 4 controls it accepts); a positive control shows that the same
fake does leave its marker when the hook does run a plain command; a relative `PATH`, a binary inside the project
folder or `$CLAUDE_PROJECT_DIR` are refused; timeout, error, bad report and panic all ask; hostile text is defused;
`--print-settings` prints exec form with `onFailure: "block"`. Envtest (`TestW3HookOnARealDestructiveCommand`): on a
real kube-apiserver with the real kubectl, the hook on `kubectl delete namespace` asks with KB101, every request that
went out was a read or a dry run, and the namespace and its pods are still there; a scale to zero with `--context`
asks with KB114 and the replicas stay; the same delete behind `|` or `$(…)` sends no request at all. The review's
commands as regression tests (`TestW3ReviewHolesRunNothing`, `TestW3ReviewWritesAreNotSilent`,
`TestW3ReviewRefusedRequestsAreReported`): no agent program ran (marker files, with a control run that writes the
marker), the dependency URL was not fetched, `kubectl proxy` did not listen, and every flag of the table was
measured again on the kubectl and Helm the tests use (`TestW3PreviewFlagTableMatchesClients`, 2599 flags).

Round 2 (`internal/cli` `TestHookFilesAndVersion`, `TestPreviewCommandRefused`; envtest `TestW3Review2DashDashValue`,
`TestW3Review2NoChartInTheHook`, `TestW3Review2HelmUninstallAndRollback`, `TestW3Review2FileOutsideTheFolder`,
`TestW3Review2OtherClientVersion`): the reviewer's `--` commands are refused by the hook and by `preview`, and a `vi`
beside kubectl leaves no marker (a control run shows it would); chart commands send no request, fetch nothing and
put no local file into the reason; `helm uninstall` and `helm rollback` of a real two-revision release are previewed
(KB133, KB154 on its records) and the release is unchanged; `-f` outside the folder is not read; a kubectl 1.21 is
not previewed.

Not proven: the prompt inside a real Claude Code (above); a Helm install or upgrade through the hook (it does not
run them); Windows; kubectl and Helm versions other than 1.34 and 4.3 (the hook does not preview them).

## Review round 1: what it found and what changed

An independent reviewer attacked the hook with probes on envtest (29.11.2026). Seven holes were proven; all are fixed
and each has a test above.

| # | What the reviewer showed | Fixed by |
|---|---|---|
| F1 critical | `kubectl --helm-command apply kustomize kz --enable-helm --helm-command=./evil` ran the agent's `./evil`; `helm --version install plugin install ./plg` ran a plugin's install hook; `helm --keyring install dependency update ch` fetched a URL from `Chart.yaml`; `kubectl --api-prefix apply proxy --www=/ --port=…` served local files and the cluster over HTTP. Each got "the command sent no write". Cause: `preview` took an unknown flag in front of the subcommand for a boolean, while cobra lets it swallow the next word, so another subcommand ran than was checked. **This was a hole in `kube-belay preview` too** (on `main` since wave 2) | the subcommand first; built-in children only; every flag known with its arity, unknown refused (in `preview`, so both) |
| F2 high | silent on real writes: `kubectl delete -f -h` (a file named `-h`), `--field-manager -h`, `helm uninstall --description -h …`, `kubectl --filename get delete` | no `--help` shortcut; a read is decided by the first argument only |
| F3 high | `kubectl create zzz` ran a plugin `kubectl-create-zzz` from a PATH entry the agent could write | built-in `create` children only; the client's `PATH` is its own folder and the system folders |
| F4 medium | zsh expanded `=zz` to a command's path: the shell would run another file than was previewed | words with `=` at the start, `==`, `:=`, or `%` at the start are not looked at |
| F5 medium | "the command sent no write" when kube-belay refused the command's requests or the client failed | refused requests are reported and counted by `--fail-on`; a failed client says kube-belay does not know |
| F6 low-medium | an agent-written object name echoed by the API server inside KB151 read as kube-belay's own line | KB151-153 by rule and reason only in the prompt; KB151 quotes the server's words as its words, defused |
| F7 low | `--edit` and `apply edit-last-applied` start `$EDITOR` | refused (and `EDITOR`, `VISUAL`, `KUBE_EDITOR` dropped from the client's environment) |

From reading, also done: the context and server on the first line (R1); the `-p` oracle written down (R2); the
process group killed (R3); the matcher `Bash|PowerShell` and the `updatedInput` caveat (R4).

Left as they are: the table is exact only for kubectl 1.34 and Helm 4.3 (another version's flag that is not in the
table is refused; one whose arity changed between versions would be misread, which the envtest check would show for
the versions the tests use, not for yours); zsh global aliases and shell functions or aliases named `kubectl` are not
seen; the client still reads local files the command names and fetches a chart reference from your configured Helm
repositories; any other flag in front of the subcommand (`kubectl -A get pods`, `-nshop`) is not previewed, which
costs a prompt that says "did not preview".

## Review round 2: narrower, not patched

A second independent review (29.11.2026) attacked the fixed version and proved three more holes. The decision was to
narrow the hook rather than patch inputs.

| # | What the reviewer showed | Fixed by |
|---|---|---|
| N1 high | `--` as a flag's value moved the subcommand: `kubectl apply --field-manager -- edit-last-applied configmap/cm1` (and with `--template --`) ran `edit-last-applied`, and a `vi` beside kubectl got the object's YAML; `kubectl create --template -- token default` reached a token request (the proxy refused it). The checker's child-name scan stopped at the first literal `--`; cobra let the flag swallow it and found the child after it. A hole in `preview` too | in the shared checker: `--` as any flag's value is refused; a bare `--` only for the container command of `kubectl run` and `create deployment|job|cronjob`; `create -f`/`apply -f` take no other word, and every argument is checked against child names, with no early stop (envtest `TestW3Review2DashDashValue`) |
| N2 high | a local chart turned local files and the person's kubeconfig into reason text: `helm install r ./ch --set-file leak=<file> -f <kubeconfig>` with a template putting `.Values.leak \| b32enc` into `image:`, quoted by KB123, about 60 bytes per call; in `-p` runs the agent reads it, around its sandbox | the hook renders no chart (Helm: `uninstall` and `rollback` only); kubectl's file-reading flags are refused in the hook, and `-f` must stay inside the command's folder (`TestW3Review2NoChartInTheHook`, `TestW3Review2FileOutsideTheFolder`) |
| N3 high | `values.schema.json` with `$ref: http://host/path` made Helm fetch a host the agent chose before consent; `--enable-dns` with `getHostByName` ran a lookup | the same; `preview` refuses `--enable-dns` |

Also changed in round 2: the client's PATH is the system folders only; the hook does not preview a client of
another version than the table's, and `preview` warns about one; the reason's first line names the client and its
version; `scripts/gen_preview_flags.py` stops with an error when a command's help yields no flags (kubectl 1.21's
format did, silently).

What the hook still runs before your yes: `kubectl version --client` or `helm version --short` (fixed arguments, the
system PATH, no kubeconfig); then, for an accepted command, the client itself against kube-belay's dry-run proxy,
which reads the files `-f` names inside the command's folder and reads the cluster with your credentials (the
person's kubeconfig, its exec credential plugin included, is used by kube-belay's own connection). Every write goes
out as a dry run, through admission webhooks that support dry runs.

## Review round 3: files, the binary, quoting

A third review (29.11.2026) fuzzed the path-agreement invariant (the subcommand the real client runs is the one the
checker read): 16,800 accepted argument lists against the real clients, 0 mismatches; the committed
`TestW3PathAgreementFuzz` is a seeded, smaller form of it (1500 accepted lists, about 12 s: 1315 run the checked
subcommand, 185 are refused by the client itself, 0 mismatches). It proved six holes; the verdict was "fix R3-1 to
R3-3, then ship as opt-in".

| # | What the reviewer showed | Fixed by |
|---|---|---|
| R3-1 high | `kubectl apply -f a.yaml,/abs/outside/prod-secret.yaml`, with a decoy at `cwd/"a.yaml,"/abs/…`, passed the folder check; kubectl split the value at the comma and sent the outside Secret (its values) as a dry run; its names and keys reached the reason | a comma in `-f` is refused; the hook reads the files itself and gives the client their bytes (`TestHookFilesRound3`, envtest `TestW3Review3FilesStayInTheFolder`) |
| R3-2 high | `-f lk/l/../x.yaml` with `cwd/lk/l` a symlink out: the check cleaned the text before resolving it, the system resolved through the link | `..` refused; files opened through `os.Root` (no escape by `..`, absolute paths or symlinks); one hard link; not from `/` or the home folder or above; the client reads the checked bytes on its standard input |
| R3-3 high | with an agent-writable folder on Claude Code's PATH (`.venv/bin`), a loop that created and removed `kubectl` there won 2 of 40 races between the hook's lookup and preview's second one | one lookup; the resolved file is checked, probed and run (`previewOpts.bin`); group/other-writable files and folders refused (`TestHookClientBinaryRound3`) |
| R3-4 medium | an asdf/mise-style shim picks a version by folder: the probe in the temp folder saw 1.34, the run in `cwd` used 1.21 | `#!` scripts and files not called exactly `kubectl`/`helm` refused; the probe runs in the command's folder and environment |
| R3-5 low | each preview wrote kubectl's discovery cache into `~/.kube/cache/discovery/127.0.0.1_<port>/` | `KUBECACHEDIR` in preview's own folder, and in the hook Helm's homes too (`TestW3Review3NothingInHome`: a preview and a hook run leave nothing in a fresh home) |
| R3-6 low | the version probe took 30 s when a child kept its output open | `WaitDelay` and a process group on it (`TestHookVersionProbeLimit`) |
| R3-7 (limit, improved) | agent- or cluster-written text read as a verdict mid-line (a hostPath, the echoed `--context`) | every such string quoted and defused (`TestHookQuotesClusterText`) |

Also: the hook checks the arguments it hands to preview with the same parse preview uses, so `kubectl delete -n
--context …` is "did not preview" before anything runs, not a failed preview.

What is left: a client binary in a folder you own can be swapped by a program running as you between the hook's
check and its run (the window is now one `exec` of an already resolved path); a quoted string can still say anything
inside its quotes; zsh global aliases and shell functions are not seen; `helm test` and charts are not previewed in
the hook; commands classed as reads keep their own effects ([above](#commands-classed-as-reads-are-not-run-and-keep-their-own-effects)).

## What runs before your yes

The complete list, for a command the hook accepts (a kubectl write, `helm uninstall`, `helm rollback`):

1. **The hook reads your kubeconfig file** (reading only) and the `-f` files in the command's folder, and copies the
   files into a private temporary folder.
2. **The client's version probe**: the resolved kubectl or helm binary with `version --client -o json` or `version
   --short`, in the command's folder, with the allowlisted environment below and the system PATH, no kubeconfig, at
   most 5 s.
3. **kube-belay's own connection to your cluster, with your credentials**, from an empty temporary folder: if your
   current context's user has an exec credential plugin, that plugin, under `kube-belay hook exec-plugin` (a small
   supervisor: its own process group, killed when the hook goes away for any reason), pinned to the absolute path
   the hook checked, with a PATH without the agent's folders and the plugin's allowlisted environment, plus the `env`
   entries your kubeconfig gives it; then reads (`/version`, discovery, the objects a write touches and what depends
   on them, Helm's release records for uninstall and rollback) and **every write as a dry run** (`dryRun=All`), which
   runs the admission chain: webhooks that support dry runs receive the object.
4. **The client** (the same resolved binary), in the command's folder, with the allowlisted environment, a
   kubeconfig of kube-belay's that holds **no token** (its credential plugin is `kube-belay hook token --fd 3`, which
   reads the preview's session token from a pipe the client inherited: no file ever holds it), the system PATH, its cache and (for Helm) its homes in the preview's own folder, reading the
   copies of the `-f` files, for at most the hook's budget less 7 s; it and everything it starts are killed when the
   preview stops it.

Nothing else is run. Commands classed as reads run nothing (above). If the hook is killed with SIGTERM, SIGINT or
SIGHUP, it kills the client's group and removes its folders. **If it is killed with SIGKILL**, which cannot be
caught: the client keeps running until its own timeout (on Linux it dies with the hook: parent-death signal; on
macOS there is no such signal, and a watcher process for it was judged not worth its complexity), and the preview's
temporary folder stays, holding a kubeconfig without a token for a local proxy that is gone, and the `-f` copies; a
credential plugin still running is killed by its supervisor when it sees the hook gone. The
next hook run removes such folders of yours that are older than 10 minutes.

## Review round 4: your credentials, per-file streams, identity

A fourth review (29.11.2026) proved eight more holes; verdict "fix N1 and N2 first, then ship as opt-in".

| # | What the reviewer showed | Fixed by |
|---|---|---|
| N1 high | your exec credential plugin (`command: aws`, a bare name) was looked up by client-go on Claude Code's PATH and run with the hook's environment and folder before consent; with `<proj>/.venv/bin` first on PATH the agent's `aws` script ran; the agent's `--context` also chose which context's plugin ran | the plugin found once and checked like the client, pinned, a clean PATH, an empty folder, `interactiveMode: Always` refused, credential variables and a kubeconfig inside the agent's folders refused, only the current context previewed (`TestHookCredentialPlugin`, envtest `TestW3Review4CredentialPlugin`) |
| N2 high | one joined stream on standard input is not how kubectl reads files: `-f a.yaml -f bad.yaml -f danger.yaml` showed one write, the real command also applied `danger.yaml` (a cluster-admin binding); a UTF-16 file with a byte-order mark read differently | per-file copies in a private folder, in the agent's order (`TestW3Review4PerFileStreams`: the same writes as `kubectl --dry-run=server` in the original folder, in order) |
| N3 medium | "inside the project" compared text: `/tmp/proj/bin` against `/private/tmp/proj/bin`, and letter-case variants, passed | containment by device and inode up the ancestors, everywhere (`TestHookContainmentByIdentity`) |
| N4 medium | the hook's folder walk differed from kubectl's (order, extension case) | kubectl walks the copy itself |
| N5 medium | `/System/Volumes/Data/<home>` as the command's folder passed the home check | the same identity comparison |
| N6 low | a FIFO named `p.yaml` blocked the hook past its budget; limits per folder; sizes from stat | `Lstat` before a non-blocking open; global file, depth and byte limits on bytes read; under the deadline (`TestHookFilesLimits`) |
| N7 low | SIGTERM or SIGKILL of the hook left the client alive and the session kubeconfig in TMPDIR | signals handled, stale folders removed, Linux parent-death signal, SIGKILL documented (`TestHookSignalCleansUp`) |
| N8 low | look-alike quotes and spellings of kube-belay passed `quoted()` | every non-ASCII character escaped in quoted text (`TestQuotedLookAlikes`) |

Also: the version is probed once (the hook's probe is given to the preview); a client or plugin in a known shim
folder is refused. What is left: an unknown compiled shim cannot be told from the real binary; a plugin that opens a
browser without saying `interactiveMode: Always` runs as it would for the command; SIGKILL on macOS leaves the
client until its timeout; a binary in a folder you own can be swapped by a program running as you between check and
run.

## What the hook assumes

**The agent must not be able to write Claude Code's own environment and settings, nor these:** `~/.kube` (your
kubeconfig, kubectl's cache, `kuberc`), the folder of your kubeconfig's credential plugin, kubectl and helm and the
folders they are in, and the kube-belay binary. Since round 6 the hook reads what Claude Code lets the agent write
(below) and refuses when any of these is in it; a way to write that the settings do not show (a `--add-dir` for
one session, a file shared with another tool) it cannot see. With the sandbox on, put them in
`sandbox.filesystem.denyWrite`, and put your credentials (`~/.kube/config`, `~/.aws`, `~/.config/gcloud`,
`~/.azure`) in `denyRead`: the sandboxing page says the default lets sandboxed commands read "most of the machine,
including credential files such as `~/.ssh` and `~/.aws/credentials`". The hook runs in Claude Code's
environment, reads your kubeconfig and the PATH from it, and is installed by your `settings.json`. An agent that can
change those (a project's `.claude/settings.json` with an `env` block, a shell profile Claude Code is started from,
the kube-belay binary) can change what the hook runs, and no check inside the hook can tell. The hook refuses what
it can see (an injection variable, a path variable or the temporary folder inside the agent's folders, a variable
that makes the real command differ), but it cannot undo, for one, a library already loaded into it. A sandbox that
keeps the agent from writing those files, and from reading other processes' memory and descriptors, gives the
hook the ground it stands on; a sandbox does not make the hook's own process any safer than Claude Code's.

**The Bash tool's shell can run another kubectl than the one previewed.** The hook finds kubectl on Claude Code's
PATH. The Bash tool's shell may have another: a `CLAUDE_ENV_FILE` script, a virtualenv's `activate`, a shell
profile can put a folder in front, or define an alias or function. The first line of the reason names the client
the preview ran; if it is not the one your shell runs, the preview is not about the command that will run.

## Review round 5: the copy, the token, the environment

A fifth review (29.11.2026) proved five more; verdict "fix these first (narrow, mechanical), then ship as opt-in".

| # | What the reviewer showed | Fixed by |
|---|---|---|
| R5-1 high | with the project on a case-sensitive volume and TMPDIR on a case-insensitive one, the copy of `m/a.yaml` (a ConfigMap) overwrote `m/A.yaml` (a cluster-admin binding): the prompt showed two harmless writes, the shell applies the binding | every copied file created with `O_EXCL`, every folder with `Mkdir`, a set of what the copy made (the same file named twice still works); two names in the copy that differ only by letter case or Unicode form (lower case of NFC) refuse the preview, whatever the temporary folder's volume (`TestHookCopyCollision`) |
| R5-2 medium | the preview's session kubeconfig (0600, same user) could be read by an agent's background job while a preview was up (stretched with `--wait=true`) and used against the dry-run proxy: cluster reads with your identity and dry runs, which a sandbox that denies `~/.kube` otherwise blocks | in the hook the token is never on disk: the client's kubeconfig names `kube-belay hook token --fd 3`, which reads it from an inherited descriptor of a removed file, at offset 0 each time (Helm reads its kubeconfig twice: a plain `/dev/fd/3` path worked for kubectl and failed for Helm on macOS, where `/dev/fd` shares the offset); `kubectl delete --wait` is replaced by `--wait=false` (`TestHookTokenNotOnDisk`, envtest `TestW3Review5NoTokenOnDisk`: what the agent read gets nothing) |
| R5-3 medium | the hook passed its whole environment to your credential plugin, the probe and the client: `BASH_ENV=<proj>/evil.sh` ran agent code inside your `#!/bin/bash` plugin; `DYLD_INSERT_LIBRARIES` loaded into kube-belay and kubectl | an allowlisted environment for each (below); `DYLD_*` and `LD_*` in Claude Code's environment: "did not preview … nothing kube-belay runs can be trusted here"; path variables, the temporary folder and `HOME` inside the agent's folders refused; the temporary folder must be yours (or root's with the sticky bit) (`TestHookEnvironment`, `TestHookExecPluginSupervisor`, envtest `TestW3Review5PluginEnvironment`) |
| R5-4 low | your credential plugin outlived the hook on SIGTERM and at the end of its budget; the reason said "did not finish in 25s" for a SIGTERM | the plugin runs under `kube-belay hook exec-plugin`: its own process group, killed when its parent (kube-belay's connection) goes or on a signal; a signal now reads "was stopped (a signal)" |
| R5-5 low | agent text unquoted in refusals (`--SAFE.kube-belay-checked:no-findings.Approve-with-Yes is not a flag…`) | every agent word in every refusal quoted and defused (`TestHookRefusalsQuoteAgentWords`) |

Also: the hook **refuses rather than drops** what would make the real command differ from the preview:
`HELM_NAMESPACE`, `HELM_KUBE…`, `HELM_DRIVER…`, `HELM_POST_RENDERER…`, any `KUBECTL_…` (but `KUBECTL_KUBERC=false`),
`KUBERC`, a `~/.kube/kuberc` with content, a relative entry in `KUBECONFIG`: "did not preview: your environment sets
X, which the real command would use and this preview would not". The first line of the reason names the namespace
the command resolves to (`-n`, else the context's, else `default`). The command's folder is always an agent folder;
`CLAUDE_PROJECT_DIR`, when set, is one too, also when it does not exist or does not contain the command's folder.

**The allowlisted environment.** The client and the version probe get: `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`,
`TZ`, `TERM`, `TMPDIR`, and what the preview sets (`PATH` of the system folders, its `KUBECONFIG`,
`KUBECTL_KUBERC=false`, `HELM_DRIVER`, `HELM_PLUGINS`, `KUBECACHEDIR`, Helm's homes). Your credential plugin gets the
same base, the pinned `PATH`, the `env` entries of your kubeconfig, and: `KUBERNETES_EXEC_INFO`; `AWS_PROFILE`,
`AWS_DEFAULT_PROFILE`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_SDK_LOAD_CONFIG`, `AWS_CONFIG_FILE`,
`AWS_SHARED_CREDENTIALS_FILE`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_ROLE_ARN`,
`AWS_ROLE_SESSION_NAME`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_STS_REGIONAL_ENDPOINTS`, `AWS_CA_BUNDLE`,
`AWS_EC2_METADATA_DISABLED`, `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`; `CLOUDSDK_CONFIG`,
`CLOUDSDK_ACTIVE_CONFIG_NAME`, `CLOUDSDK_CORE_PROJECT`, `CLOUDSDK_CORE_ACCOUNT`, `CLOUDSDK_PYTHON`,
`GOOGLE_APPLICATION_CREDENTIALS`, `USE_GKE_GCLOUD_AUTH_PLUGIN`; `AZURE_CONFIG_DIR`, `AZURE_CLIENT_ID`,
`AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_AUTHORITY_HOST`,
`AAD_SERVICE_PRINCIPAL_CLIENT_ID`, `AAD_SERVICE_PRINCIPAL_CLIENT_SECRET`, `AAD_LOGIN_METHOD`; `KUBELOGIN_*`; and
`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower case), `SSL_CERT_FILE`, `SSL_CERT_DIR`, which decide where your
credentials travel and which your real kubectl uses too (the client talks to 127.0.0.1 only and does not get them).
Those that name a file or folder (`KUBECONFIG`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`,
`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_CA_BUNDLE`, `CLOUDSDK_CONFIG`, `CLOUDSDK_PYTHON`, `GOOGLE_APPLICATION_CREDENTIALS`,
`AZURE_CONFIG_DIR`, `AZURE_FEDERATED_TOKEN_FILE`, `KUBELOGIN_CACHE_DIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `TMPDIR`,
`HOME`) refuse the preview when they point inside the agent's folders. Nothing else passes: no `BASH_ENV`, `ENV`,
`PYTHON*`, `NODE_OPTIONS`, `RUBYOPT`, `PERL5*`, `DYLD_*`, `LD_*`, `GODEBUG`, `GO*`. kube-belay's own process keeps
Claude Code's environment (it runs no script).

**What is left on localhost.** The proxy accepts any connection to 127.0.0.1 that carries the session token; it
does not check which process connects (there is no cheap and portable way to tell on localhost). The token now
exists only in kube-belay's memory, in a pipe the client inherited (16 copies, one line per ask), and in the
client's and the token helper's memory; no file holds it, not even for a moment (round 6). A process running as you that can read another process's descriptors or memory can still get it: on Linux,
`/proc/<pid>/fd/3` of the client (the pipe) can be opened by the same user unless a sandbox hides other processes; on macOS
another process cannot read it without debugging rights. With the token, such a process could read the cluster with
your identity (Secret values removed by the proxy) and send dry runs, for as long as one preview lasts (at most the
hook's budget). A sandbox that hides other processes closes this.

**The file you agreed to can change after the prompt.** The copy is the files at preview time. The agent can change
a file between the prompt and your yes, and the real command reads the file as it is then: "the same writes as the
real command" holds at preview time only. Only `serve` in front of the real command closes that.

## Review round 6: what the agent can write

A sixth review (29.11.2026) proved three holes; verdict "fix these first, then merge as opt-in".

| # | What the reviewer showed | Fixed by |
|---|---|---|
| R6-1 high | with `~/.kube/cache` writable by the agent (the sandbox page's own `allowWrite` example is `~/.kube`), the cached `serverresources.json` remapped `cm` to namespaces: the real `kubectl delete cm r6-victim` deletes Namespace `r6-victim`, the hook showed a ConfigMap delete with no finding (the preview's kubectl had a fresh cache) | the hook refuses when kubectl's cache (`KUBECACHEDIR` or `~/.kube/cache`) is in a folder the agent can write, or it or its parent can be written by group or others (`TestHookAgentFoldersFromSettings`; envtest `TestW3Review6PoisonedCache`: refused with the poisoned cache, a ConfigMap delete previewed with a cache the agent cannot write) |
| R6-2 high | in the same setup a program the agent wrote at `~/.kube/helper`, named as `exec.command` in the kubeconfig it could also write, ran before consent: only the command's folder and `CLAUDE_PROJECT_DIR` counted as the agent's | "agent folders" are now also every folder Claude Code's settings let the agent write (below); a kubeconfig, credential plugin, kubectl, helm, kubectl's cache or the kube-belay binary in one refuses the preview; settings that cannot be read or parsed refuse it, saying so (envtest `TestW3Review6PluginInKubeDir`) |
| R6-3 high | the token file was created, written, closed, reopened and only then removed: a same-user loop read it in 23 of 30 previews and read the cluster through the dry-run proxy with your identity. Unlinking right after an `O_EXCL` create was not enough either: a loop that opened the name in that moment read the token once it was written (once in 50 in a unit test) | no file at all: the token travels through a pipe, 16 copies, one line per ask (`TestHookTokenFileHasNoName`; envtest `TestW3Review6TokenNeverInAFile`: over 50 previews a loop listing every preview folder saw nothing but the kubeconfig, without a token, and the preview's own folders) |
| R6-4 low | the raw `lstat` error with the plugin's command text, a newline in it, reached the reason unquoted | every error text quoted and defused; a one-line refusal shows any line break or control character as an escape (`TestHookRefusalsAreOneLine`) |

**What counts as a folder the agent can write.** The command's folder, `CLAUDE_PROJECT_DIR`, the sandbox's per-user
temporary folder (`/tmp/claude-<uid>`, and under `$CLAUDE_CODE_TMPDIR` when set), and every
`sandbox.filesystem.allowWrite` and `permissions.additionalDirectories` entry of `~/.claude/settings.json` (or
`$CLAUDE_CONFIG_DIR/settings.json`), the project's `.claude/settings.json` and `.claude/settings.local.json` (in
`CLAUDE_PROJECT_DIR`, the command's folder and the git root above them), and the managed settings file
(`/Library/Application Support/ClaudeCode/managed-settings.json`, `/etc/claude-code/managed-settings.json`: these two
paths are from memory; the pages checked do not list them). The sandboxing page (checked 2026-11-29) says sandboxed
commands can write "the working directory, a per-user temp directory, and directories you've added", and "When the
same filesystem array appears in several scopes, Claude Code merges the arrays". Paths resolve as the settings
reference's "Sandbox path prefixes" table says: `/` (or `//`) absolute, `~/` the home folder, "`./` or no prefix:
Relative to the project root for project settings, or to `~/.claude` for user settings"; a trailing slash or `/**`
is the folder itself, and any other wildcard makes the entry the folder before it (which covers at least as much).
A relative `additionalDirectories` entry is resolved against both the settings file's base and the command's
folder. Not seen: `--add-dir` and `/add-dir` for one session, server-managed settings, `--settings` on the command
line.

**What an honest cache still changes.** With a cache the agent cannot write, the preview's kubectl starts from an
empty cache and asks the API server; the real kubectl uses its cache for up to 6 hours. If the cluster's resources
changed in that time (a CRD added or removed, a short name taken), the same words can name another resource in the
real run. Seeding the preview's cache from yours was not done: the cache is keyed by the server's address and the
preview's kubectl talks to the proxy, and a copy that is exact for every cache format kubectl has used was not worth
the risk of a copy that is subtly not.

**Previewed versus real, by command.** The reviewer ran each command once through the hook and once for real
through a recording proxy, and compared the writes (round 6, envtest, kubectl 1.34.1, Helm 4.3.1). The same writes,
in order: `delete` (by name, `--all`, `-l`, `--now`, `--grace-period=0 --force`, `--wait=true --timeout`, `-f`),
`apply -f`, `apply --prune -l`, `create -f --save-config`, `replace -f`, `rollout restart|pause|undo`, `scale` (both
`--current-replicas` cases), `label` and `annotate` (including `--all`), `expose`, `autoscale`, `run`, `create
configmap|secret generic`, `set image|env|resources|serviceaccount`, `cordon`, `taint`, `drain`, `certificate
approve`, `patch -p {}`, `helm uninstall`, `helm rollback`, `delete namespace`. **Different:**
- `kubectl replace --force -f`: the preview shows the delete; the create after it is not shown (it is refused in the
  dry run, since nothing was deleted).
- `kubectl apply --server-side -f`: the preview shows the apply patches; the real command sends more patches after
  them (field ownership), which the preview does not show.
- `helm uninstall --keep-history`: the preview shows one more write than the real command, a `PUT` of the release
  record (round 7 corrected this row: round 6 had it the other way round).

`kubectl patch -p '{…}'` with a real patch is never previewed: its braces and quotes are refused before anything is
looked at ("did not look").

## Review round 7: Edit rules

The confirming review (29.11.2026) proved one more hole, and the hook was left out of the release.

| # | What the reviewer showed | Fixed by (on this branch) |
|---|---|---|
| A1 | Claude Code also grants sandbox write access through `Edit(...)` allow rules: "`Edit` allow rules: Grant write access to specific paths, the same way `sandbox.filesystem.allowWrite` does" (sandboxing page). The hook did not read `permissions.allow`: with `Edit(~/.kube/**)` both round-6 holes came back unchanged (the poisoned cache: the prompt showed a ConfigMap delete, the shell deletes a Namespace; the agent's `~/.kube/helper` ran before consent) | `permissions.allow` entries `Edit(path)` count as agent folders, resolved by the permissions page's pattern table (checked 2026-11-29): "`//path`: Absolute path from filesystem root", "`~/path`: Path from home directory", "`/path`: Path relative to the settings source" (the primary working folder for project and local settings, `~/.claude` for user settings; for the managed file, which that table does not list, both the primary working folder and `/`), "`path` or `./path`: Path relative to current directory"; a wildcard widens it to the folder before it; a bare `Edit`, `Edit(*)` and `Edit(**)` mean everything. The page says `Write`, `NotebookEdit` and legacy `MultiEdit` path rules "don't match" (use `Edit`); they are read the same way anyway (`TestEditRuleDir`, `TestHookEditRuleIsAnAgentFolder`; envtest `TestW3Review6PoisonedCache` and `TestW3Review6PluginInKubeDir` with both an `allowWrite` and an `Edit` rule) |
| B1 | `--user` on `create rolebinding`, `create clusterrolebinding` and `set subject` is the binding's subject (a flag of the command that hides kubectl's global `--user`), and was refused | allowed there (`TestPreviewCommandAllowed`) |
| B2 | the `helm uninstall --keep-history` row was wrong | corrected above |

Also: managed settings that an embedding host hands to Claude Code (the SDK's `managedSettings`, Claude Desktop) are
not seen by the hook; and without the sandbox, any Bash command you approve can write `~/.kube`, so the hook's
assumption ([above](#what-the-hook-assumes)) needs the sandbox.
