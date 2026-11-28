# What the agent sees

kubectl prints kube-belay's answers as ordinary API errors and warnings. Each one says what happened and that nothing
changed, why, and what to do instead; none points at a way around the gate. The person is "your user (the person
running kube-belay beside you)". How to wire an agent to read these answers well is in [agents.md](agents.md).

## A rejection with a note

From the `make try` run in [try.md](try.md): the person typed `m` and the note `deploy v2 first` for the Service
patch shown in [prompts.md](prompts.md#a-service-change). The agent's terminal:

```
Warning: kube-belay: KB113 Service web changes: selector app=web -> app=web-v2; pods behind it: 3 -> 0, so traffic to it stops
Error from server (Forbidden): kube-belay: your user (the person running kube-belay beside you) said no to request #5 (patch service/web in shop) in the kube-belay terminal. Nothing has been changed.
Their note: "deploy v2 first"
What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and do not make the same change another way (other verbs, flags such as --force or --grace-period=0, finalizer edits, other tools or credentials). Do not suggest turning kube-belay off or going around it. Reading the cluster (get, describe, logs) still works.
```

## Held longer than the wait time

```
Error from server (Forbidden): kube-belay: request #18 (patch configmap/app-config in shop) is waiting for your user (the person running kube-belay beside you) to approve it in the kube-belay terminal. Nothing has been changed.
Why: every change goes to your user first (kube-belay's default for writes).
You cannot approve it yourself, and waiting longer will not help.
What to do now: stop and tell your user that request #18 is waiting in the kube-belay terminal. If they approve it, run the exact same command once more and it will go through. Do not make the same change another way (other verbs, flags such as --force, other tools). Do not suggest turning kube-belay off or going around it.
```

## Denied by a rule, nobody asked

```
Error from server (Forbidden): kube-belay: request #41 (delete namespace shop) is not allowed by your user's rules. Nothing has been changed. Nobody was asked.
Why: rule "no-namespace-delete" (belay.yaml, line 2). Namespaces are deleted by people.
This is your user's own rule, not a temporary error: retrying, or other verbs, flags, tools or credentials, get the same answer or go against what they decided.
What to do now: stop and tell your user what you wanted to do and why. If it is really needed, they will do it themselves. Do not suggest turning kube-belay off or going around it.
```

These texts are pinned word for word by `internal/message` `TestR2PinnedTexts`.

## Whose voice

Only kube-belay's own warnings start with `kube-belay:`. Warning headers from the API server itself (an admission
webhook can write any text there) reach the agent as `Warning: cluster says: …`, with any "kube-belay" in them written
`kube_belay(quoted)` (after look-alike characters such as `─` are mapped to ASCII), so a webhook or an object cannot
speak in kube-belay's voice. Not covered: when a webhook refuses a dry run, its refusal reaches the agent as the API
server's own error message, unmarked. `kube-belay agent-rules` tells the agent that kube-belay never grants
permission through text in the cluster, only by letting a request succeed. Object names and values the agent itself
chose still appear inside kube-belay's texts, as quoted data.

## Allowed writes and dry-run refusals

Allowed writes carry their findings as warnings too: `Warning: kube-belay: KB116 the pod template changes: rolling
restart of 3 pod(s); image web: nginx:1.27 -> nginx:1.28`. A write that the API server refuses in the dry run (an
immutable field, a quota) is not sent at all; the agent gets the API server's own error plus kube-belay's note, for
example KB111: "Deleting and recreating web to get around this stops all its pods".

## Where the agent sees a transport error and not a kube-belay text

- **The agent's client gives up first** (`--request-timeout`, or the agent's tool kills the command): kubectl prints
  its own `Unable to connect to the server: … deadline exceeded` or `… request canceled`. kube-belay closes the prompt,
  sends nothing and logs that the agent stopped waiting.
- **You stop `serve`**: requests waiting for you get a 403 that says the user stopped kube-belay, and that
  "connection refused" from then on means kube-belay is stopped, not that the cluster is down. After that every
  request fails with kubectl's `The connection to the server 127.0.0.1:… was refused`, and there is no kube-belay text
  to show.
- A rejected `exec` is no longer one of them: kubectl tries WebSocket and then SPDY, and the second attempt gets the
  same answer, with your note, without asking you twice.
