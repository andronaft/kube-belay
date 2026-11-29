# Quiet mode: `serve --policy quiet` (experimental)

**Quiet mode is experimental, and it is off unless you name a cluster for it.** On a development cluster that you
name, it lets three narrow kinds of change through without a prompt; everything else is asked as with
`--policy builtin`. It has been through two independent review rounds, and a third is planned. Each round so far
found a way to pass a write the person would not call harmless: round 1 a JSON patch that copied another registry's
image into a Deployment after the dry run, and ConfigMap data that was a script a pod then ran; round 2 an
"annotation" write that also re-sent `privileged: true` and so undid the person's hardening made a moment before,
and annotation keys that tools act on (`janitor/ttl` makes kube-janitor delete the object). Each was closed by
narrowing what passes. Use it where an unwanted change costs you little. It is on `main`, not in a release.

```bash
kube-belay serve --context kind-dev --policy quiet --quiet-context kind-dev --quiet-annotation-domain example.com
```

## When it is on

- `--policy quiet` is the built-in defaults plus quiet mode, and nothing else. It cannot be combined with a policy
  file or with `--observe`. When `~/.config/kube-belay/belay.yaml` exists, serve refuses to start with
  `--policy quiet`: it would ignore that file and every rule in it without a word. Move the file away to use quiet
  mode, or keep it with `--policy <that file>` without quiet mode.
- `--quiet-context` names a kubeconfig context by its exact name. Repeat it for more than one. There is no default
  and no wildcard.
- `--quiet-annotation-domain` names a domain of your own (exact, lower case, no wildcard; repeat for more). Only
  annotation keys under it (`example.com/owner`) can pass. A domain that is, or is under, one Kubernetes, Helm or a
  common tool acts on, or that contains such a tool's word, is refused at start (the list is `serviceDomains` and
  `servicePrefixWords` in [internal/consequence/quiet.go](../internal/consequence/quiet.go)).
- serve refuses to start when a named context, or the context it runs on, its kubeconfig cluster name or its API
  server's host name contains `prod` in any case. This is a guard against a mistake, not a proof: an EKS endpoint
  host carries no name, and a cluster called `live` passes.
- When the context serve runs on is not one you named, quiet mode is off: the banner says `quiet OFF` and every
  write asks. When it is on, the banner says `WEAKER THAN THE BUILT-IN DEFAULTS: EXPERIMENTAL quiet mode on context …`.
- More than 20 quiet writes in a minute switch quiet mode off for the rest of the session, with a `!!!` line: every
  write asks again. An agent at ordinary work makes a few a minute (the 25 everyday actions below have 6); every
  attack of the reviews that needed a race or a loop sent tens to thousands.

The names come from the command line only, not from a file. An agent that runs as your OS user can write policy
files, but it cannot change the command you started serve with. It can edit `~/.kube/config` and rename a context;
an agent that can do that can also reach the cluster without kube-belay ([threat-model.md](threat-model.md), A1).

## What passes

A write passes quietly only when all of these hold:

1. It is a patch of an object that exists, as a merge patch or a strategic merge patch. Creates, deletes,
   evictions, updates (PUT) and server-side applies are asked: an update and an apply send every field they hold,
   so a field someone changed since the dry run would be put back. The only subresource is `/scale` (for the scale
   up).
2. **It sends only what it changes.** Every value in the body must be one the dry run changes; the only exceptions
   are the merge key `name` that addresses a container in a strategic merge patch and the directive below. A body
   that also sends the current value of another field (`privileged: true`, `replicas: 2`) is asked: if someone
   changed that field between the dry run and the write, the write would put the old value back, and kube-belay
   could not see it (review round 2). A merge patch that sends a list sends the whole list, so it is asked.
3. **Its bytes fix what it stores.** A JSON patch is asked (`copy`, `move`, `test` and indexes act on what is stored
   when it arrives: review round 1). In a strategic merge patch every `$` directive is asked except
   `$setElementOrder/<list>` whose entries carry only `name`: on the API server it takes no value from the stored
   object and deletes nothing, and `kubectl set image` sends it. A merge patch may carry no `$` key at all.
4. The dry run ran on the object kube-belay read: its answer carries the same resourceVersion (a dry run answers
   with the stored one), or the write is asked.
5. It is not in a system or tooling namespace (one whose name contains `kube`, `system`, `openshift`, `cattle`,
   `istio`, `linkerd`, `argo`, `flux`, `cert-manager`, `ingress`, `gateway`, `monitoring`, `prometheus`, `grafana`,
   `vault`, `external-secrets`, `velero`, `karpenter`, `keda`, `calico`, `tigera`, `cilium`, `kyverno`,
   `gatekeeper`, `operator`, `crossplane`, `knative`, `tekton`, `local-path` or `metallb`).
6. The dry run succeeded, on an API kube-belay trusts to dry-run (not an aggregated API), and no consequence rule
   found anything above info, and nothing is "could not check" (KB152, KB109). The only info finding allowed is
   KB116 (rolling restart) with an image change.
7. Nothing passes quietly while you have paused the agent with `[p]`. After you say no to any write to an object (on
   screen, or late), no write to that object passes quietly for an hour, whatever its body or subresource.
8. No server-side apply owner (`operation: Apply`) of the object changes: not a new one, a gone one, a field gained
   or a field lost (review round 1).
9. kube-belay compares the dry run's answer with the stored object field by field, and **every** difference is one
   of the three shapes below, all of the same shape. Two shapes in one write are asked.

A write never passes because no rule fired. It passes because its whole diff, and its whole body, were recognised.

### Fields left out of the comparison

| Field | Why it may change |
|---|---|
| `metadata.resourceVersion` | the API server gives every write a new one (the dry run's is checked separately, item 4) |
| `metadata.generation` | the API server counts spec changes in it; it is a counter, no one acts on its value |
| `metadata.managedFields` | checked on its own (item 8) |
| `status`, for Deployments, StatefulSets and a `/scale` answer | these kinds have a status subresource, so a write to the object cannot change it; a controller can write it between kube-belay's read and the dry run |

Everything else counts: labels, ownerReferences, finalizers, the uid, a deletion timestamp, list order, an empty
value against an absent one. A change a mutating admission webhook makes in the dry run is a difference outside the
shape, and the write is asked.

**kubectl's last-applied record.** `kubectl.kubernetes.io/last-applied-configuration` may change with a shape only
when it existed before and changes in exactly the fields the write changes, to the same values. A record written for
the first time, or one that differs elsewhere, is asked.

### The three shapes

**1. An annotation** added, changed or removed in the object's own `metadata.annotations` of a Deployment or
StatefulSet, whose key is `kubernetes.io/change-cause` (the Deployment controller only copies it to the new
ReplicaSet for `kubectl rollout history`) or has, before the `/`, exactly a domain you named. Subdomains of it ask,
and so do unprefixed keys: tools act on keys of every form (review round 2: kube-janitor deletes an object with
`janitor/ttl`; LitmusChaos reads `litmuschaos.io/chaos`, Polaris `polaris.fairwinds.com/exempt`; the API server
reads a DaemonSet's unprefixed `deprecated.daemonset.template.generation`, kiwigrid's k8s-sidecar a ConfigMap's
`k8s-sidecar-target-directory`). A Pod template annotation restarts pods and is asked; so are annotations of every
other kind.

*What is not promised:* a controller in your cluster may act on keys under your own domain too. You know that; kube-
belay does not.

**2. More replicas** on a Deployment: `spec.replicas` goes up, through the object or `/scale`. In one serve session,
each Deployment may grow quietly to at most twice, and at most 10 more than, the lower of the replicas it had when
the session first saw a scale of it and the replicas it has now; a change of its replicas that does not pass quietly
(one you approved) starts the count again from what it then has (review round 2: after an approved 11 → 1, 1 → 20
passed against 11). Asked: no HorizontalPodAutoscaler list read in full, or one that targets it; a Deployment at 0;
strategy `Recreate`; pods that mount a PersistentVolumeClaim or an ephemeral volume; pods with a `priorityClassName`
(more of them can preempt other pods), a `hostPort` or `hostNetwork` (port clashes); a `/scale` write whose
Deployment kube-belay could not read. StatefulSets are asked.

*What is not promised:* an application that must run once (a scheduler, a leader without election) breaks with a
second copy, and more pods use more of the cluster and of what they call. The limits are a choice, not a proof, and
they reset when serve restarts.

**3. An image upgrade** of a container or init container of a Deployment: the same repository, written the same way,
from a version to a higher version of the same form. A version is at least two numbers (`1.25`, `v2.3.1`,
`1.25.4-alpine`); the `v` prefix and everything after the numbers (`-alpine`) must be the same, and the numbers must
be greater, compared one by one (`1.9` → `1.10` passes). A downgrade, another build (`-debug`,
`-windowsservercore-ltsc2022`), `node:20`, `alpine:3`, `stable-2`, anything with `latest`, and digests are asked.
StatefulSets and DaemonSets are asked. KB115 (Recreate) and KB125 (all at once) are high and ask.

*What is not promised:* kube-belay does not check that the tag exists. A higher number that does not exist
(`nginx:999.0`) passes; the rollout's new pods then cannot pull their image and wait, and the old ReplicaSet keeps
the rest of the pods running (with the default `maxUnavailable: 25%`, up to a quarter of them stop). A new image may
also be broken or hostile; whoever can push a tag to that repository decides what runs.

### The plan's fourth shape was dropped

The plan listed a fourth shape, the data of a ConfigMap outside `kube-system`. Review round 1 showed why no word
list makes it harmless: ConfigMap data is code and configuration. A ConfigMap `runner-scripts` mounted by a
Deployment as `/scripts/run.sh` was changed quietly to a script that sends the pod's service-account token away, and
a quiet scale up then started a pod that ran it; the same holds for Kyverno context ConfigMaps, cloudflared ingress
rules, `rook-config-override`, Prometheus and Fluent Bit configuration. Every ConfigMap write is asked.

## What you see

Each write that passes quietly is printed on its own line once the API server accepted it, with each changed field
and its old and new value (up to 400 characters each), and the session count:

```
10:42:07  write  QUIET  #12 patch deployment/web in shop: image tag nginx:1.25.3 → nginx:1.25.4 (quiet write 3 this session)
            spec.template.spec.containers.0.image: "nginx:1.25.3" → "nginx:1.25.4"
```

A write the API server refused is printed and not counted, and the agent is not told it passed; a write whose
client went away before an answer is printed as such and not counted. While a prompt is open, other lines wait (200
at most); a `!!!` line is never dropped, and on release a line counts the quiet writes whose lines were dropped. The
log has each quiet write with `"by": "quiet"`, its shape, the change and every changed field with its old and new
value, whole (a value over 4 KiB as its sha256 and length). The agent gets a warning: `kube-belay: request #12
passed without asking your user, under quiet mode, which your user turned on for this cluster: …`. A write quiet
mode does not let through is asked as before, with a line `Quiet mode: asked, because …` in its box.

**After the write.** kube-belay compares what the API server stored (its answer to the write) with the dry run, on
the same fields. On any difference, or when the answer is too large (over 6 MiB) or unreadable, it prints `!!! …
passed quietly, but the API server STORED SOMETHING ELSE …`, logs a `quiet_mismatch` event and warns the agent.
**This is after the fact: the write has happened.** It catches a webhook or a writer that changed a field the write
also sets; it cannot see a change to a field the write does not send, which is why item 2 exists.

## How it is tested

- Every input the consequence rule tests evaluate is collected and judged with the body a careful client would
  send. No input with a finding above info passes; every rule fires in at least one input and is asked in at least
  one. For KB115, KB125, KB141 and KB153 there are inputs that are a recognised change which only the finding makes
  ask; for the other 33 rules no recognised change can carry their finding, so this test does not prove their
  finding is what asks (`consequence` `TestMain`, `TestQuietFindingGated`).
- The shapes and about 110 cases that must ask (`consequence` `TestQuietShapes`, `TestQuietAsks`,
  `TestQuietLastApplied`, `TestQuietAnnotation`).
- Against a real API server with the real kubectl: 25 everyday actions, the adversarial cases, and each attack of
  review rounds 1 and 2 (envtest `TestW3Quiet…`, `TestW3Review…`, `TestW3Review2…`). Numbers and limits are in
  [tested.md](tested.md#wave-3).

Not tested: a real mutating webhook, a controller acting on an annotation, any managed cloud cluster.

## Review round 1

An independent review attacked quiet mode with probes on envtest (29.11.2026) and proved four holes:

| Finding | Fixed by |
|---|---|
| High: a JSON patch `copy` from an annotation into the image dry-ran as a tag bump; a second connection changed the annotation between the dry run and the write; the stored image was another registry's, nothing was asked (won 1 race in 9) | JSON patches and `$` directives ask; the stored result is compared afterwards |
| High: ConfigMap data is code (a mounted script, then a quiet scale up ran it) | the ConfigMap shape is gone |
| Medium: scale ups unbounded in a loop (306 replicas, 0 prompts); a no to 2 → 5 bypassed by 2 → 4 and 4 → 5 | a bound per Deployment and session; a no covers the object for an hour |
| Medium: two quiet patches moved a field from the person's apply owner to `kubectl-patch` | any change of an Apply owner's fields asks |

## Review round 2

A second independent review (29.11.2026) proved one high and five medium or low findings:

| Finding | Fixed by |
|---|---|
| High: a quiet write re-sent current values of fields outside its shape; `kubectl patch -p '{"metadata":{"annotations":{"note":"routine"}},"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"privileged":true}}]}}}}'` undid the person's `privileged: false` made between the dry run and the write in 6 of 10 trials, logged as "annotation note", and the after-check was blind (both sides held the old value); likewise `replicas: 2` after the person's scale to 0, and a server-side apply with `--force-conflicts` | the body may send only what the write changes; updates and server-side applies ask; a dry run on another resourceVersion asks |
| Medium: `janitor/ttl`, `litmuschaos.io/chaos`, `polaris.fairwinds.com/exempt` passed | a closed list of annotation keys: `kubernetes.io/change-cause` and domains you name |
| Medium: downgrades, `-debug` and `-windowsservercore` builds, tags that do not exist passed | upgrades of the same form only; a missing tag is documented |
| Medium: after an approved 11 → 1, a quiet 1 → 20 | the bound is against the lower of the first-seen and the current replicas, reset by a change you approve; priority classes and host ports ask |
| Low: an answer over 6 MiB cut the connection after the write, with no line and no count | the answer streams through, the write is counted and said to be not compared |
| Low: past 200 waiting lines a `!!!` line was dropped | never; dropped quiet lines are counted; a flood switches quiet mode off |

## What quiet mode does not promise

- It is a closed list of changes kube-belay believes are harmless on a development cluster. "Harmless" depends on
  your applications and controllers, which kube-belay does not see. Every "what is not promised" above stands.
- Each review round found a way through. Assume a third one may too.
- It does not make kube-belay a wall ([threat-model.md](threat-model.md)): everything that holds for the built-in
  defaults holds here, and quiet mode lets more through.
