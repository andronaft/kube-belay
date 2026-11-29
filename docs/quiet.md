# Quiet mode: `serve --policy quiet`

On a development cluster that you name, quiet mode lets three kinds of ordinary change through without a prompt.
Everything else is asked as with `--policy builtin`. Quiet mode is on `main`, not in a release. It has been through
one review round, which proved four holes; what was changed is under [Review round 1](#review-round-1).

```bash
kube-belay serve --context kind-dev --policy quiet --quiet-context kind-dev
```

## When it is on

- `--policy quiet` is the built-in defaults plus quiet mode, and nothing else. It cannot be combined with a policy
  file or with `--observe`. When `~/.config/kube-belay/belay.yaml` exists, serve refuses to start with
  `--policy quiet`: it would ignore that file and every rule in it (a deny you rely on included) without a word.
  Move the file away to use quiet mode, or keep it with `--policy <that file>` without quiet mode.
- `--quiet-context` names a kubeconfig context by its exact name. Repeat it for more than one. There is no default
  and no wildcard.
- serve refuses to start when a named context, or the context it runs on, its kubeconfig cluster name or its API
  server's host name contains `prod` in any case. This is a guard against a mistake, not a proof: an EKS endpoint
  host carries no name, and a cluster called `live` passes.
- When the context serve runs on is not one you named, quiet mode is off. The banner says `quiet OFF` and every
  write asks.
- When it is on, the banner prints it as `WEAKER THAN THE BUILT-IN DEFAULTS: quiet mode on context …`.

The names come from the command line only, not from a file. An agent that runs as your OS user can write policy
files, but it cannot change the command you started serve with. It can edit `~/.kube/config` and rename a context;
an agent that can do that can also reach the cluster without kube-belay ([threat-model.md](threat-model.md), A1).

## What passes

A write passes quietly only when all of these hold:

1. It is a patch or an update of an object that exists. Creates, deletes, evictions and server-side applies that
   create are asked. The only subresource is `/scale` (for the scale up); `/status` and every other subresource is
   asked.
2. **Its own bytes fix what it stores.** The decision is made on the dry run, and the same bytes are sent after it;
   in between, the cluster can change. So:
   - a JSON patch is always asked: its operations act on what is stored when it arrives (`copy` and `move` take
     values from elsewhere in the object, `test` and list indexes depend on it);
   - a strategic merge patch with any `$` directive (`$patch`, `$retainKeys`, `$deleteFromPrimitiveList`,
     `$setElementOrder`) is asked;
   - an update (PUT) passes only when its body carries the resourceVersion that was dry-run, so that the API
     server refuses it if anything changed in between;
   - a merge patch, a strategic merge patch without directives and a server-side apply set literal values and may
     pass.

   `kubectl set image`, `kubectl set env` and a client-side `kubectl apply` of a Deployment send a strategic merge
   patch with `$setElementOrder/containers`, so they are asked. `kubectl patch` (strategic or merge), `kubectl
   annotate` and `kubectl scale` are not affected.
3. It is not in a system or tooling namespace. A namespace whose name contains `kube`, `system`, `openshift`,
   `cattle`, `istio`, `linkerd`, `argo`, `flux`, `cert-manager`, `ingress`, `gateway`, `monitoring`, `prometheus`,
   `grafana`, `vault`, `external-secrets`, `velero`, `karpenter`, `keda`, `calico`, `tigera`, `cilium`, `kyverno`,
   `gatekeeper`, `operator`, `crossplane`, `knative`, `tekton`, `local-path` or `metallb` is asked.
4. The dry run succeeded, on an API kube-belay trusts to dry-run (not an aggregated API), and no consequence rule
   found anything above info. Nothing is "could not check" (KB152, KB109). The only info finding allowed is KB116
   (rolling restart) with an image change.
5. Nothing passes quietly while you have paused the agent with `[p]`. After you say no to any write to an object (on
   screen, or late), no write to that object passes quietly for an hour, whatever its body or subresource. (The code
   also asks when a policy rule asks; with `--policy quiet` there is no policy file, so only the built-in rules
   apply.)
6. kube-belay compares the dry run's answer with the stored object field by field, and **every** difference is one
   of the three shapes below, all of the same shape. Two shapes in one write are asked.

A write never passes because no rule fired. It passes because its whole diff was recognised.

### Fields left out of the comparison

| Field | Why it may change |
|---|---|
| `metadata.resourceVersion` | the API server gives every write a new one |
| `metadata.generation` | the API server counts spec changes in it; it is a counter, no one acts on its value |
| `metadata.managedFields` | compared on its own, below |
| `status`, for Deployments, StatefulSets and a `/scale` answer | these kinds have a status subresource, so a write to the object cannot change it; a controller can write it between kube-belay's read and the dry run |

Everything else counts: labels, ownerReferences, finalizers, the uid, a deletion timestamp, list order, an empty
value against an absent one. The dry run is what the API server would store, so a change a mutating admission
webhook makes shows in it: a sidecar it adds or a label it sets is a difference outside the shape, and the write is
asked.

**Field owners.** Any change to a server-side apply owner (`operation: Apply`) asks: a new owner, a gone owner, a
field gained or a field lost. An owner that gains fields removes them when a later apply of its leaves them out; an
owner that loses a field no longer removes it, so the person's later apply that drops it keeps it (review round 1).
Owners of kind `Update` may change (they only record who wrote a field last).

**kubectl's last-applied record.** `kubectl.kubernetes.io/last-applied-configuration` may change with a shape only
when it existed before and changes in exactly the fields the write changes, to the same values. `kubectl apply`
deletes what this record has and the next manifest lacks, so a record rewritten freely could make the next apply
delete fields. A record written for the first time, or one that differs elsewhere, is asked.

### The three shapes

**1. An annotation** added, changed or removed in `metadata.annotations` of a Deployment or StatefulSet (the
object's own metadata; an annotation of the Pod template restarts pods and is asked). Other kinds are asked:
a Service's annotations drive cloud load balancers and external-dns, a ServiceAccount's map cloud identities, a
custom resource's are read by its operator, the API server reads a DaemonSet's unprefixed
`deprecated.daemonset.template.generation`, and tools read unprefixed keys on ConfigMaps (kiwigrid's k8s-sidecar,
used by the Grafana chart, reads `k8s-sidecar-target-directory` to choose where it writes the ConfigMap's files), so
ConfigMap annotations are asked too. The key must be outside the service prefixes: a prefix (the part before the
`/`) that is, or is a subdomain of, `kubernetes.io`, `k8s.io`, `x-k8s.io`, `k8s.aws`, `helm.sh`, a GitOps or
deployment tool's (`argoproj.io`, `fluxcd.io`, `weave.works`, `k14s.io`, `carvel.dev`, `cattle.io`, `rancher.io`,
`keel.sh`, `stakater.com`, `pusher.com` and more), a mesh's, ingress's or load balancer's (`istio.io`,
`linkerd.io`, `traefik.io`, `konghq.com`, `haproxy.org`, `universe.tf`, `cilium.io` and more), a cloud's
(`amazonaws.com`, `google.com`, `gke.io`, `azure.com` and more), or a secrets, policy, backup, scaling or
observability tool's (`hashicorp.com`, `cert-manager.io`, `kyverno.io`, `velero.io`, `karpenter.sh`,
`prometheus.io`, `datadoghq.com` and more); the full list is `serviceDomains` in
[internal/consequence/quiet.go](../internal/consequence/quiet.go). A prefix that contains a word such as `kube`,
`helm`, `argo`, `flux`, `mesh`, `inject`, `reload`, `ingress`, `cloud`, `aws`, `vault`, `secret`, `backup`, `scale`,
`deploy`, `policy`, `webhook`, `operator` or `controller` is asked too, whatever its domain. One key under a service
prefix passes: `kubernetes.io/change-cause`, which the Deployment controller only copies to the new ReplicaSet for
`kubectl rollout history`. Keys without a prefix (`owner`, `note`) and keys with your own domain
(`example.com/ticket`) pass, except `deprecated.daemonset.template.generation` and `k8s-sidecar-target-directory`.

*Why it is harmless:* Kubernetes itself acts on no annotation of a Deployment's or StatefulSet's own metadata
outside its own prefixes. *What is not promised:* a controller in your cluster may act on any annotation it likes,
unprefixed keys included. kube-belay cannot see that. If you run one that acts on an unprefixed key or on your own
domain, quiet mode lets that change through.

**2. More replicas** on a Deployment: `spec.replicas` goes up, through the object or `/scale`. In one serve
session, each Deployment may grow quietly to at most twice, and at most 10 more than, the replicas it had when the
session first saw a scale of it; beyond that every scale up of it is asked (review round 1: 32 steps of ×2 or +10
took a Deployment to 306 replicas without a prompt). Asked: no HorizontalPodAutoscaler list read in full, or one
that targets it; a Deployment at 0 (it may have been stopped on purpose); strategy `Recreate`; pods that mount a
PersistentVolumeClaim or an ephemeral volume (a second pod may write the same volume); a `/scale` write whose
Deployment kube-belay could not read. StatefulSets are asked: a new member can change a cluster's quorum, and each
new pod gets new volumes.

*Why it is harmless:* more pods of the same template, which a scale down undoes. *What is not promised:* an
application that must run once (a scheduler, a leader without election) breaks with a second copy, and more pods
use more of the cluster and of what they call. kube-belay does not know which applications are like that. The limits
are a choice, not a proof, and they reset when serve restarts.

**3. An image tag** of a container or init container of a Deployment, from one version to another of the same
repository, written the same way (`nginx:1.25` to `docker.io/library/nginx:1.26` is asked). A version has at least
two numbers: `1.25`, `v2.3.1`, `1.25.4-alpine`. `node:20`, `alpine:3` and `stable-2` name a line of releases that
moves, and are asked; so is anything with `latest`. Digests are asked: a tag next to a digest is not what runs, and
a digest says nothing to a person reading the log. StatefulSets are asked (an image change can run a one-way data
upgrade on each member), and so are DaemonSets (the API server bumps an annotation with every template change, so
the change was never one shape anyway). KB115 (Recreate) and KB125 (all at once) are high and ask, and so does KB123
(`latest`, no tag). In practice this shape is reached by `kubectl patch` and by clients that send a merge patch or a
server-side apply, not by `kubectl set image` (above).

*Why it is harmless:* the workload rolls to another build of the same repository, the usual way, and setting the old
tag back undoes it. *What is not promised:* the new image may be broken or hostile; whoever can push a tag to that
repository decides what runs. A tag is not immutable unless your registry makes it so.

### The plan's fourth shape was dropped

The plan listed a fourth shape, the data of a ConfigMap outside `kube-system`. Review round 1 showed why no word
list makes it harmless: ConfigMap data is code and configuration. A ConfigMap `runner-scripts` mounted by a
Deployment as `/scripts/run.sh` was changed quietly to a script that sends the pod's service-account token away, and
a quiet scale up then started a pod that ran it; the same holds for Kyverno context ConfigMaps, cloudflared ingress
rules, `rook-config-override`, Prometheus and Fluent Bit configuration. The log kept the first 80 characters of the
value, so the payload left no trace. Every ConfigMap write is asked now, as with `--policy builtin`.

## What you see

Each write that passes quietly is printed on its own line once the API server accepted it, with each changed field
and its old and new value (up to 400 characters each), and the session count:

```
10:42:07  write  QUIET  #12 patch deployment/web in shop: image tag nginx:1.25.3 → nginx:1.25.4 (quiet write 3 this session)
            spec.template.spec.containers.0.image: "nginx:1.25.3" → "nginx:1.25.4"
```

A write the API server refused is printed too, and not counted. The log has each one with `"by": "quiet"`, its shape
(`"shape": "image-tag"`), the change (`"reason"`) and every changed field with its old and new value, whole (a value
over 4 KiB as its sha256 and length). The session summary at Ctrl-C (and `kube-belay log --summary`) has a line for
them. The agent gets the answer of the write with a warning: `kube-belay: request #12 passed without asking your
user, under quiet mode, which your user turned on for this cluster: kube-belay recognised it as image tag … It is
logged`. A write quiet mode does not let through is asked as before, and its box has a line
`Quiet mode: asked, because …`.

**After the write.** kube-belay compares what the API server stored (its answer to the write) with the dry run the
write was let through on, without the same fields. On any difference it prints `!!! … passed quietly, but the API
server STORED SOMETHING ELSE than the dry run showed: …`, logs a `quiet_mismatch` event and adds a warning to the
agent's answer. **This is after the fact: the write has happened.** It catches a webhook or a writer that changed
the object between the dry run and the write; it does not undo anything.

## How it is tested

- Every input the consequence rule tests evaluate is collected and judged with the most permissive body (a merge
  patch). No input with a finding above info passes; every rule fires in at least one input and is asked in at least
  one (a new rule without a test fails). That alone proves little: for most rules a verb, kind, path or shape check
  asks before the finding counts. For KB115, KB125, KB141 and KB153 there are inputs that are a recognised change
  which only the finding makes ask. For the other 33 rules no recognised change can carry their finding
  (`consequence` `TestMain`, `TestQuietFindingGated`).
- The shapes and about 90 cases that must ask (`consequence` `TestQuietShapes`, `TestQuietAsks`,
  `TestQuietLastApplied`).
- Against a real API server with the real kubectl: 25 everyday actions, the adversarial cases, and each attack of
  review round 1 (envtest `TestW3QuietEverydayActions`, `TestW3QuietAdversarial`, `TestW3Review…`). Numbers and
  limits are in [tested.md](tested.md#wave-3).

Not tested: a real mutating webhook (the mutation is a unit case), a controller acting on an annotation, any
managed cloud cluster.

## Review round 1

An independent review attacked quiet mode with probes on envtest (29.11.2026) and proved four holes:

| Finding | Fixed by |
|---|---|
| High: a JSON patch `copy` from an annotation into the image dry-ran as a tag bump; a second connection changed the annotation (itself a quiet write) between the dry run and the write; the stored image was another registry's, nothing was asked, the log said `nginx:1.25.3 → nginx:1.25.4` (won 1 race in 9) | a write must fix what it stores by its own bytes (above); the stored result is compared afterwards |
| High: ConfigMap data is code (a mounted script, then a quiet scale up ran it) | the ConfigMap shape is gone |
| Medium: scale ups unbounded in a loop (306 replicas, 0 prompts); a no to 2 → 5 bypassed by 2 → 4 and 4 → 5 | a bound per Deployment and session; a no covers the object for an hour |
| Medium: two quiet patches moved a field from the person's apply owner to `kubectl-patch`, so the person's later apply kept a field it dropped | any change of an Apply owner's fields asks |

Also changed after it: images on Deployments only, versions with two numbers; annotations not on DaemonSets or
ConfigMaps; every quiet write on its own line with whole values; serve refuses `--policy quiet` next to a policy
file; `kube-belay agent-rules` no longer says the user approves every change.

## What quiet mode does not promise

- It is a closed list of changes kube-belay believes are harmless on a development cluster. "Harmless" depends on
  your applications and controllers, which kube-belay does not see. Every "what is not promised" above stands.
- A write with literal values can still meet a changed object: a webhook runs again on the real write, and an
  object changed in between gets the same values on top. kube-belay sees that only afterwards (above).
- It does not make kube-belay a wall ([threat-model.md](threat-model.md)): everything that holds for the built-in
  defaults holds here, and quiet mode lets more through.
