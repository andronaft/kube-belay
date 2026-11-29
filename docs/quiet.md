# Quiet mode: `serve --policy quiet` (experimental)

**Quiet mode is not shipped in this release.** It is experimental, kept on branch `feat/w3-quiet` for a later
release, and off unless you name a cluster for it. On a development cluster that you name, it lets three narrow kinds
of change through without a prompt; everything else is asked as with `--policy builtin`. Seven independent review
rounds attacked it, and six found a way to pass a write the person would not call harmless: round 1 a JSON patch
that copied another registry's image into a Deployment after the dry run, and ConfigMap data that was a script a pod
then ran; round 2 an "annotation" write that also re-sent `privileged: true` and undid the person's hardening, and
annotation keys tools act on; round 3 a race on the very field the quiet write sets; round 5 data volumes other than
claims, a rollout that stops the only pod, a paused Deployment; round 6 a pod template checked against a deny list;
round 7 an answer of 504 to a write the API server had stored. Round 4 found none. Each was closed by narrowing what
passes; since round 3 a quiet write carries a resourceVersion precondition, and since round 6 the Deployment around
the change is checked against an allowlist.

```bash
kube-belay serve --context kind-dev --policy quiet --quiet-context kind-dev \
  --quiet-namespace shop --quiet-annotation-domain example.com
```

## When it is on

- `--policy quiet` is the built-in defaults plus quiet mode, and nothing else. It cannot be combined with a policy
  file or with `--observe`. When `~/.config/kube-belay/belay.yaml` exists, serve refuses to start with
  `--policy quiet`: it would ignore that file and every rule in it without a word. Move the file away to use quiet
  mode, or keep it with `--policy <that file>` without quiet mode.
- `--quiet-context` names a kubeconfig context by its exact name. Repeat it for more than one. There is no default
  and no wildcard.
- `--quiet-namespace` names a namespace by its exact name (repeat for more; no wildcards). Quiet mode applies only
  there: with no namespace named, nothing passes quietly, and the banner says so. A name with a system or tooling
  word (below) is refused at start (review round 6: a list of words does not know `traefik`, `rook-ceph`, `olm`,
  `dex`, `kong` or `sealed-secrets`, so the namespaces are named instead).
- `--quiet-annotation-domain` names a domain of your own (exact, lower case, no wildcard; repeat for more). Only
  annotation keys under it (`example.com/owner`) can pass. A domain that is, or is under, one Kubernetes, Helm or a
  common tool acts on, or that contains such a tool's word, is refused at start (the list is `serviceDomains` and
  `servicePrefixWords` in [internal/consequence/quiet.go](../internal/consequence/quiet.go)).
- serve refuses to start when a named context, or the context it runs on, its kubeconfig cluster name or its API
  server's host name contains `prod` in any case, and when another context of the kubeconfig whose context or
  cluster name contains `prod` points at the same server URL (a `dev` context for a production server). This is a
  guard against a mistake, not a proof: an EKS endpoint host carries no name, a cluster called `live` passes, and the
  same server under another name (an IP for a host name) is not seen. URLs are compared after lower-casing, dropping
  a trailing dot and slashes, and writing out the default port.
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
   `$setElementOrder/<list>` whose entries carry only `name`, for a list the same patch also sends entries of, and
   only when the dry run keeps that list's order (`kubectl set image` sends it; review round 3:
   `$setElementOrder/initContainers` in an image write put back an order the person had changed). A merge patch may
   carry no `$` key at all, no body may repeat a key, and a strategic merge patch may not send two containers of one
   name.
4. **It is conditional on the object kube-belay read.** In quiet mode, and only for a write that would pass quietly,
   kube-belay adds `metadata.resourceVersion` (the one of the object it just read) to the agent's patch, dry-runs
   that body, judges it again on that dry run, and forwards exactly that body. The API server refuses the write
   with 409 if the object changed after kube-belay's read, so nobody's change made in between is overwritten (review
   round 3: the person's `nginx:1.27.2`, stored in the window, was replaced by the agent's `nginx:1.25.4`, and a
   scale to 0 was undone). Such a 409 reaches the agent as the API server's own conflict, and the serve line says
   `refused by the API server (changed in between), not counted`. This is the one place where kube-belay sends bytes
   other than the agent's: it decodes the agent's patch, adds that one field and encodes it again, so the bytes
   differ from the agent's in more than the field (keys are sorted, `<`, `>` and `&` are written as `\u003c` and so
   on; numbers stay as the agent wrote them). The values are the same, and those re-encoded bytes are what is
   dry-run, judged and sent. A body that is not valid UTF-8 is asked instead of being re-encoded. The log keeps the
   bytes that went out (`verdict.sent`, whole up to 64 KiB) next to the agent's body's sha256. Splicing the field into
   the agent's own bytes would avoid the re-encoding, but it needs a JSON editor of its own that must agree with the
   API server's parser; kube-belay does not do that. A write that is asked instead is shown and, after your yes, sent exactly as the agent sent it,
   with nothing added. A body that already carries a resourceVersion passes only if it is the one kube-belay read.
   The API server enforces a resourceVersion in a merge or strategic merge patch, on the object and on `/scale`
   (envtest `TestW3PreconditionIsEnforced`).
5. It is in a namespace you named, and not in a system or tooling namespace (one whose name contains `kube`, `system`, `openshift`, `cattle`,
   `istio`, `linkerd`, `argo`, `flux`, `cert-manager`, `ingress`, `gateway`, `monitoring`, `prometheus`, `grafana`,
   `vault`, `external-secrets`, `velero`, `karpenter`, `keda`, `calico`, `tigera`, `cilium`, `kyverno`,
   `gatekeeper`, `operator`, `crossplane`, `knative`, `tekton`, `local-path` or `metallb`).
6. The dry run succeeded, on an API kube-belay trusts to dry-run (not an aggregated API), and no consequence rule
   found anything above info, and nothing is "could not check" (KB152, KB109). The only info finding allowed is
   KB116 (rolling restart) with an image change.
7. Nothing passes quietly while you have paused the agent with `[p]`. After you say no to any write to an object (on
   screen, or late), and after a prompt on it that nobody answered in time, no write to that object passes quietly
   for an hour, whatever its body or subresource.
8. No server-side apply owner (`operation: Apply`) of the object changes: not a new one, a gone one, a field gained
   or a field lost (review round 1).
9. kube-belay compares the dry run's answer with the stored object field by field, and **every** difference is one
   of the three shapes below, all of the same shape. Two shapes in one write are asked.

A write never passes because no rule fired. It passes because its whole diff, and its whole body, were recognised.

Two more limits on how many: more than 20 quiet writes in a minute switch quiet mode off. The slot is taken when the
decision is made, under a lock, before the write is sent, so concurrent writes cannot all pass (review round 3: 60
at once all passed a limit counted afterwards); the 21st is asked.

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
ReplicaSet for `kubectl rollout history`; it is free text, and it relabels the current revision there, so a misleading
note passes) or has, before the `/`, exactly a domain you named. Subdomains of it ask,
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
(one you approved) can lower the count's start to what it then has, never raise it (review round 2: after an
approved 11 → 1, 1 → 20 passed against 11; review round 4: approved scale-downs of one, each followed by a quiet
×2, took a Deployment from 3 to 36). In all, quiet scale ups add at most 20 pods a serve session across all
Deployments; after that every scale up asks, and each QUIET line of a scale up shows the running total. Asked: no
HorizontalPodAutoscaler list read in full, or one that targets it; a Deployment at 0 or at 1 (with ×2 the only quiet
step from 1 is 1 → 2: exactly the case of an application that must run once); a `maxSurge` that resolves to 0;
strategy `Recreate`; pods with any volume that is not pod-local (below); pods with a `priorityClassName`
(more of them can preempt other pods), a `hostPort` or `hostNetwork` (port clashes); a `/scale` write whose
Deployment kube-belay could not read. StatefulSets are asked.

*What is not promised:* an application that must run once (a scheduler, a leader without election) breaks with a
second copy, and more pods use more of the cluster and of what they call. The limits are a choice, not a proof, and
they reset when serve restarts.

**3. An image upgrade** of a container (not an init container, whose image change asks: review round 6, an init
container ran database migrations) of a Deployment: the same repository, written the same way,
from a version to a higher version of the same form and the same major version. A version is at least two numbers
(`1.25`, `v2.3.1`, `1.25.4-alpine`); the `v` prefix and everything after the numbers (`-alpine`) must be the same,
the first number must be the same (under major version 0 the second too: semantic versioning promises nothing
under 0.x, so `0.1` → `0.99` asks), and the numbers must be greater, compared one by one (`1.9` → `1.10` passes).
A new major version (`postgres:15.4` → `16.0`), a downgrade, another build (`-debug`, `-windowsservercore-ltsc2022`),
`node:20`, `alpine:3`, `stable-2`, anything with `latest`, digests and numbers of more than 9 digits are asked; so is
any image change of a Deployment whose pods mount a volume that is not pod-local, because a new version may run
irreversible data migrations on it (review round 3: a quiet `postgres:15.4` → `16.0` with a data volume; review
round 5: postgres on an inline `nfs` volume). It asks as well when the Deployment is paused (the change would be
stored now and roll out later, when someone resumes it), when its existing strategy can stop all its pods at once,
resolved as the Deployment controller resolves `maxSurge` and `maxUnavailable` (percentages of surge round up, of
unavailable down, and when both come to 0 unavailable is 1: with one replica, `maxSurge: 0` and `maxUnavailable:
25%` stop the only pod first), and with one replica unless `maxSurge` resolves to at least 1. StatefulSets and
DaemonSets are asked. KB115 (Recreate) and KB125 (all at once, now on the resolved numbers) are high and ask.

**Pod-local volumes.** For the scale up and the image upgrade, a volume is pod-local only when it is an `emptyDir`,
`configMap`, `secret` or `downwardAPI` volume, or a `projected` volume of only those sources. Every other kind
(`persistentVolumeClaim`, `ephemeral`, `nfs`, `iscsi`, `csi`, `hostPath`, `cephfs`, `image`, a projected service
account token, trust bundle or pod certificate, a volume with no source kube-belay can name …) asks: it may hold
data another pod shares, or that a new version migrates.

**The Deployment around the change, on an allowlist.** For the scale up and the image upgrade, every key of the
Deployment's `spec` and of its pod template must be on this list, with the values given; any other key, or one a
newer API adds, asks (review round 6: the checks were a list of what to refuse, and what it did not name passed).
KB141's pod risks ask on top.

| Where | Allowed | Why it is allowed, or what is refused |
|---|---|---|
| Deployment `spec` | `replicas`, `selector`, `template`, `minReadySeconds`, `revisionHistoryLimit`, `progressDeadlineSeconds` | how many and which pods, and rollout pacing |
| | `strategy` of type `RollingUpdate` with `maxSurge`, `maxUnavailable` | resolved as the controller does (above); `Recreate` asks |
| | `paused` absent or false | a paused Deployment asks for both shapes |
| template `metadata` | `labels`, `annotations`, `creationTimestamp` (empty) | the pods' labels and annotations stay as they are |
| pod `spec` | `containers`, `initContainers` (each on the container list below), `volumes` (pod-local only) | |
| | `restartPolicy: Always`, `terminationGracePeriodSeconds`, `dnsPolicy` `ClusterFirst` or `Default`, `schedulerName: default-scheduler`, `enableServiceLinks`, `hostname`, `subdomain`, `readinessGates` | how the pod runs inside its own sandbox |
| | `serviceAccountName`, `serviceAccount`, `automountServiceAccountToken`, `imagePullSecrets` | the same identity and pull secrets as the pods that already run |
| | `securityContext` with only `runAsNonRoot`, `runAsUser`, `runAsGroup`, `fsGroup`, `supplementalGroups`, `fsGroupChangePolicy`, `seccompProfile` `RuntimeDefault` | no sysctls, no SELinux or AppArmor or Windows overrides |
| | `affinity`, `nodeSelector`, `tolerations`, `topologySpreadConstraints` | but none that names `node-role.kubernetes.io/control-plane` or `master`, and no toleration of every taint |
| | (refused) `hostNetwork`, `hostPID`, `hostIPC`, `hostUsers`, `shareProcessNamespace`, `priorityClassName`, `priority`, `preemptionPolicy`, `runtimeClassName`, `overhead`, `resourceClaims`, `nodeName`, `schedulingGates`, `hostAliases`, `dnsConfig`, `os`, `ephemeralContainers`, `activeDeadlineSeconds`, `setHostnameAsFQDN` | they reach the node, preempt, bypass the scheduler, share devices, or change the pod's network identity |
| container (and init container) | `name`, `image`, `command`, `args`, `env`, `envFrom`, `livenessProbe`, `readinessProbe`, `startupProbe`, `lifecycle`, `imagePullPolicy`, `workingDir`, `terminationMessagePath`, `terminationMessagePolicy` | what runs inside the container |
| | `ports` without `hostPort`, `resources` with only `limits` and `requests` (no `claims`), `volumeMounts` with `mountPropagation` only `None` | `subPath` and `subPathExpr` are allowed: they stay inside a pod-local volume |
| | `stdin`, `stdinOnce`, `tty` false only; `restartPolicy: Always` on an init container (a sidecar) | |
| | `securityContext` with only `allowPrivilegeEscalation: false`, `privileged: false`, `readOnlyRootFilesystem`, `runAsNonRoot`, `runAsUser`, `runAsGroup`, `capabilities.drop`, `seccompProfile` `RuntimeDefault`, an empty `seLinuxOptions` | `privileged: true`, `capabilities.add`, `procMount`, SELinux options with values and Windows options ask; hardened charts write `privileged: false` and `seLinuxOptions: {}` |

**The rollout must be settled.** kube-belay reads the ReplicaSets the Deployment controls (an ownerReference to its
uid). A scale up or an image upgrade asks when more than one of them has pods, when the one with pods is on another
template than the Deployment's (its `pod-template-hash` label aside), and when they cannot be listed in full: in
those states the controller puts new pods into old ReplicaSets too (proportional scaling), so the template
kube-belay checked is not what they run (review round 6: a paused Deployment, and one mid-rollout from an `nfs`
template).

*What is not promised:* kube-belay does not check that the tag exists. A higher number that does not exist
(`nginx:1.999`) passes; the rollout's new pods then cannot pull their image and wait, and the old ReplicaSet keeps
the rest of the pods running: as many pods as `maxUnavailable` resolves to (rounded down; at least 1 when
`maxSurge` also resolves to 0) stop and do not come back until the tag is fixed. A new image may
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
**This is after the fact: the write has happened.** A writer who changes the object between kube-belay's read and
its write no longer gets this far: the resourceVersion precondition (item 4) makes the API server refuse the quiet
write. What the after-check is still for is the API server doing something on the real write that it did not do on
the dry run (a webhook that mutates differently, or a defaulting change), and an answer it cannot read. The `!!!`
line names each differing field with the dry run's and the stored value (quoted, cut), and **quiet mode then goes
off for the rest of the session**: a dry run that is not what the API server stores cannot be the basis of a quiet
pass (review round 4: a webhook that changed the image to another registry and added `privileged: true` on real
writes only was caught by this line).

**Query parameters.** A quiet write may carry only `fieldManager`, `fieldValidation` and `pretty` in its query;
anything else asks (review round 7: with `?timeout=1ms`, which `kubectl --request-timeout` also sends, the API
server answered 504 and stored the write anyway).

**When the answer is ambiguous.** A 409 is the precondition's refusal, and any other 4xx except 408 and 429 a
refusal of the request: not stored, not counted, reserved pods given back. Every other answer (5xx, 408, 429, none at
all) may mean the write was stored: it is a `!!!` line, counted, the reserved pods stay taken, and kube-belay reads the
object to say which it was ("unchanged: not stored", "now holds what the dry run showed: stored", or "changed since;
look at it"). The agent's text for kube-belay's own 502 says the write may have been stored, not that nothing has
been changed.

**When the API server does not answer.** If the forwarded write gets no answer (the connection fails, kube-belay's
own 502 after 60 s), the line is a `!!!` line: `no answer from the API server; the write may have been stored`, with what reading the
object told, logged as `quiet_unknown`. It is not reported as an answer of the API server's.

**When the agent goes away.** Once kube-belay has decided to send a quiet write, it sends it and reads and checks
the answer even if the agent's client has gone (review round 3: a disconnect in the right millisecond hid a stored
write from the count and the check). The line then says `stored, the agent had gone away`. When serve stops, it waits
up to 10 s for quiet writes still in flight, and prints a `!!!` line (and logs `quiet_unknown`) for each still
unanswered: it may have been stored.

## How it is tested

- Every input the consequence rule tests evaluate is collected and judged with the body a careful client would
  send. No input with a finding above info passes; every rule fires in at least one input and is asked in at least
  one. For KB141 and KB153 there are inputs that are a recognised change which only the finding makes ask (KB115 and
  KB125 are also checked by the image shape itself since round 5); for the other 35 rules no recognised change can carry their finding, so this test does not prove their
  finding is what asks (`consequence` `TestMain`, `TestQuietFindingGated`).
- The shapes and about 120 cases that must ask (`consequence` `TestQuietShapes`, `TestQuietAsks`,
  `TestQuietLastApplied`, `TestQuietAnnotation`).
- Against a real API server with the real kubectl: 25 everyday actions, the adversarial cases, each attack of review
  rounds 1, 2 and 3, and the resourceVersion precondition itself (envtest `TestW3Quiet…`, `TestW3Review…`,
  `TestW3Review2…`, `TestW3Review3…`, `TestW3PreconditionIsEnforced`). Numbers and limits are in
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

## Review round 3

A third independent review (29.11.2026) proved two silent passes and three more findings:

| Finding | Fixed by |
|---|---|
| High: a race on the field the quiet write sets: the person stored `nginx:1.27.2` in the ~5 ms between kube-belay's dry run and its write; the quiet patch stored `nginx:1.25.4`, logged as `1.25.3 → 1.25.4`, no `!!!`; the same for replicas after the person's scale to 0 | a quiet write is dry-run and forwarded with the resourceVersion kube-belay read: the API server refuses it (409) after any change |
| High: `$setElementOrder/initContainers`, a list the image write did not otherwise touch, put back the person's previous init container order, logged as "image tag" | `$setElementOrder` only for a list the patch also sends entries of, and only with its order unchanged |
| Design: a major image upgrade of a database with a data volume passed | the same major version only; any image change of pods with a claim asks |
| Proven: 60 concurrent writes on 60 Deployments all passed the flood limit | the slot is taken under a lock before the write is sent |
| Proven (2 of 40): a client disconnect hid a stored write from the count and the after-check | the write and its answer complete without the client |

Also closed after it: a body that repeats a key, two containers of one name, version numbers too long to compare,
and control characters in an annotation value (`kubectl describe` prints them raw) are asked.

## Review round 4

A fourth independent review (29.11.2026) proved no silent harmful pass and found these:

| Finding | Fixed by |
|---|---|
| Approved scale-downs of one reset the bound: 3 → 6 quiet, 6 → 5 approved, 5 → 10 quiet … 36 with four approvals | an approved change can only lower the base |
| A forward with no answer (kube-belay's own 502) was printed as "the API server answered HTTP 502, nothing counted", though the write was stored | a `!!!` line that says the write may have been stored |
| The doc called the conditioned body "the agent's body plus one field"; it is a re-encoding | said as it is; the sent bytes are logged; invalid UTF-8 asks; numbers keep their digits |
| An HorizontalPodAutoscaler created between the dry run and the write does not stop a quiet scale up (creating one does not change the Deployment's resourceVersion) | documented below |
| A webhook that mutates only real writes (another registry, `privileged: true`) was caught by the after-check, and quiet mode went on | the `!!!` line shows the stored values, and quiet mode goes off |
| A quiet write in flight at shutdown left no result | serve waits for it, and says what is unknown |
| `0.1` → `0.99` passed as a minor upgrade | under major 0 the minor must stay |

## Review round 5

A fifth independent review (29.11.2026, a semantic angle) found the byte path, the kinds and the API surface held,
and proved three silent passes in the semantic guards:

| Finding | Fixed by |
|---|---|
| Pods on inline `nfs`, `iscsi`, `csi` or `hostPath` volumes (postgres on NFS) were scaled 1 → 2 and upgraded quietly: only claims were checked | only pod-local volumes (`emptyDir`, `configMap`, `secret`, `downwardAPI`, `projected` of those) pass |
| Replicas 1, `maxSurge: 0`, `maxUnavailable: 25%`: the controller resolves unavailable to 1 and stops the only pod first; KB125 did not fire, and `set image … nginx:1.999` passed | KB125 resolves the fenceposts as the controller does (outside quiet mode too); the image shape asks when the existing strategy can stop every pod, and for one replica without surge |
| An image change of a paused Deployment was stored, printed as if rolled out, and rolled out at `rollout resume`, whose prompt showed only `spec.paused` going | the image shape asks on a paused Deployment; a write that unpauses one says, at info (KB116), that it rolls out whatever was changed while paused |

Decided with it: a scale up from 1 asks, and so does one with `maxSurge` resolving to 0; at most 20 pods a session
are added quietly; a prompt that times out counts as a no for the hour; a `dev` context for a server a `prod`
context also points at is refused.

## Review round 6

A sixth independent review (29.11.2026) checked the pod template field by field. The bytes, the precondition, the
pod budget and the fenceposts held (405 of 405 combinations against the controller's arithmetic). It proved four
silent passes, all from one cause, the template around the diff checked against a list of what to refuse:

| Finding | Fixed by |
|---|---|
| Scale ups of pods with `privileged`, `hostPID`, `hostIPC`, `capabilities.add: [SYS_ADMIN]`, a control-plane nodeSelector and toleration, a shared `resourceClaims` entry passed | the Deployment's spec and pod template on an allowlist (above) |
| A scale up during a paused or in-progress rollout put pods into an old ReplicaSet (an `nfs` template) | the rollout must be settled; a paused Deployment asks |
| An init container that ran migrations against a database over the network was upgraded quietly (`shop-migrate:1.4.0 → 1.9.0`) | init container images ask |
| Image upgrades passed in `traefik`, `rook-ceph`, `olm`, `dex`, `kong`, `sealed-secrets-x` and for `kyverno` in `default` | quiet mode applies only in namespaces you name |

Also: the pods a refused scale up reserved are given back, so the count on the QUIET line is what was added; server
URLs are compared normalised.

## Review round 7

The seventh, confirming review (29.11.2026) proved one more pass, so quiet mode stays out of this release:

| Finding | Fixed on the branch by |
|---|---|
| A quiet-eligible PATCH with `?timeout=900us…1500us` was answered 504 and stored; the line said "the API server answered HTTP 504, nothing counted", the pods were given back (27 added against the budget of 20), and no after-check ran | only `fieldManager`, `fieldValidation` and `pretty` in the query; every ambiguous answer counted as maybe stored, the object read to tell |
| The agent's text for kube-belay's own 502 on a quiet write said "Nothing has been changed" | it says the write may have been stored |
| Several containers' images could change in one quiet write | one container's image per write |
| Hardened charts (`privileged: false`, `seLinuxOptions: {}`) asked | both allowed |

Measured with it on real manifests (envtest `TestW3Review7Usefulness`): `kubectl create deployment`, `helm create`'s
chart applied by kubectl, a restricted-profile and a hardened manifest all pass a quiet image upgrade and a 2 → 3
scale up.

## What quiet mode does not promise

- It is a closed list of changes kube-belay believes are harmless on a development cluster. "Harmless" depends on
  your applications and controllers, which kube-belay does not see. Every "what is not promised" above stands.
- A HorizontalPodAutoscaler created after kube-belay listed the autoscalers, and before the quiet scale up is
  stored, does not stop it: creating an autoscaler does not change the Deployment's resourceVersion, so the
  precondition does not see it. The autoscaler then sets the replicas back to its own count at its next sync, usually
  within seconds.
- A Deployment owned by an operator or a Helm release is changed quietly like any other, and its owner's next sync
  or `helm upgrade` puts its own values back; the quiet change does not last, and a change that does not last can
  still have done something while it lasted.
- An image upgrade may migrate data the pods reach over the network (a database behind a Service, a bucket):
  kube-belay sees only volumes, and setting the old tag back does not undo such a migration.
- A scale up may place pods on any node the template allows, and it costs CPU, memory and money on the cluster and
  on what the pods call; the 20-pod budget a session is the only bound.
- A node chosen by name (`nodeAffinity` with `matchFields` on `metadata.name` of a control-plane node) is not seen:
  only the control-plane role labels are.
- A ReplicaSet that matches the Deployment's selector but is not yet adopted (no ownerReference) is not counted as
  one of its ReplicaSets; the controller adopts it at its next sync.
- Two serve instances keep separate counters (the flood limit, the pod budget, the scale bases, the noes).
- The log grows by up to 64 KiB per quiet write (the body that went out) and is not rotated.
- A write that changes nothing passes without a prompt in quiet mode as everywhere, with its limits
  ([threat-model.md](threat-model.md), E4).
- Six of seven review rounds found a way through. Assume the next one may too.
- It does not make kube-belay a wall ([threat-model.md](threat-model.md)): everything that holds for the built-in
  defaults holds here, and quiet mode lets more through.
