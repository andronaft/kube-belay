# Quiet mode: `serve --policy quiet`

On a development cluster that you name, quiet mode lets four kinds of ordinary change through without a prompt.
Everything else is asked as with `--policy builtin`. Quiet mode is on `main`, not in a release.

```bash
kube-belay serve --context kind-dev --policy quiet --quiet-context kind-dev
```

## When it is on

- `--policy quiet` is the built-in defaults plus quiet mode. It cannot be combined with a policy file or with
  `--observe`.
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
   create are asked. The only subresource is `/scale` (for shape 2); `/status` and every other subresource is asked.
2. It is not in a system or tooling namespace. A namespace whose name contains `kube`, `system`, `openshift`,
   `cattle`, `istio`, `linkerd`, `argo`, `flux`, `cert-manager`, `ingress`, `gateway`, `monitoring`, `prometheus`,
   `grafana`, `vault`, `external-secrets`, `velero`, `karpenter`, `keda`, `calico`, `tigera`, `cilium`, `kyverno`,
   `gatekeeper`, `operator`, `crossplane`, `knative`, `tekton`, `local-path` or `metallb` is asked.
3. The dry run succeeded, on an API kube-belay trusts to dry-run (not an aggregated API), and no consequence rule
   found anything above info. Nothing is "could not check" (KB152, KB109). The only info finding allowed is KB116
   (rolling restart) with an image change.
4. The policy asks only by its default for writes. A rule of yours that asks still asks, nothing passes quietly
   while you have paused the agent with `[p]`, and a request you said no to (the same method, path and body) does
   not pass quietly for an hour afterwards.
5. kube-belay compares the dry run's answer with the stored object field by field, and **every** difference is one
   of the four shapes below, all of the same shape. Two shapes in one write are asked.

A write never passes because no rule fired. It passes because its whole diff was recognised.

### Fields left out of the comparison

| Field | Why it may change |
|---|---|
| `metadata.resourceVersion` | the API server gives every write a new one |
| `metadata.generation` | the API server counts spec changes in it; it is a counter, no one acts on its value |
| `metadata.managedFields` | compared on its own, below |
| `status`, for Deployments, StatefulSets, DaemonSets and a `/scale` answer | these kinds have a status subresource, so a write to the object cannot change it; a controller can write it between kube-belay's read and the dry run |

Everything else counts: labels, ownerReferences, finalizers, the uid, a deletion timestamp, list order, an empty
value against an absent one. The dry run is what the API server would store, so a change a mutating admission
webhook makes shows in it: a sidecar it adds or a label it sets is a difference outside the shape, and the write is
asked.

**Field owners.** A server-side apply owner (`operation: Apply`) that is new, or that gains a field, makes the write
ask: such an owner removes the fields it owns when a later apply of its leaves them out, so handing it fields can
make the next apply delete them. Owners of kind `Update` may change (they only record who wrote a field last), and an
Apply owner may lose fields (it then removes less).

**kubectl's last-applied record.** `kubectl.kubernetes.io/last-applied-configuration` may change with a shape only
when it existed before and changes in exactly the fields the write changes, to the same values. `kubectl apply`
deletes what this record has and the next manifest lacks, so a record rewritten freely could make the next apply
delete fields. A record written for the first time, or one that differs elsewhere, is asked.

### The four shapes

**1. An annotation** added, changed or removed in `metadata.annotations` of a Deployment, StatefulSet, DaemonSet or
ConfigMap. Annotations of a Pod template are not in it (they restart pods, and meshes read them). Other kinds are
asked: a Service's annotations drive cloud load balancers and external-dns, a ServiceAccount's map cloud identities,
a custom resource's are read by its operator. The key must be outside the service prefixes: a prefix (the part before
the `/`) that is, or is a subdomain of, `kubernetes.io`, `k8s.io`, `x-k8s.io`, `k8s.aws`, `helm.sh`, a GitOps or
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
(`example.com/ticket`) pass.

*Why it is harmless:* Kubernetes itself acts on no annotation of these four kinds outside its own prefixes.
*What is not promised:* a controller in your cluster may act on any annotation it likes. kube-belay cannot see that.
If you run one that acts on an unprefixed key or on your own domain, quiet mode lets that change through.

**2. More replicas** on a Deployment: `spec.replicas` goes up, through the object or `/scale`, from at least 1, to at
most twice as many and at most 10 more; no HorizontalPodAutoscaler in the namespace targets it, and the autoscaler
list was read in full (a failed or partial read asks). StatefulSets are asked: a new member can change a cluster's
quorum, and each new pod gets new volumes. A Deployment at 0 is asked: it may have been stopped on purpose.

*Why it is harmless:* more pods of the same template, which a scale down undoes. *What is not promised:* an
application that must run once (a scheduler, a leader without election, a pod that writes a `ReadWriteOnce`
volume) breaks with a second copy; more pods use more of the cluster and of what they call. kube-belay does not know
which applications are like that. The limits (×2, +10) are a choice, not a proof.

**3. An image tag** of a container or init container of a Deployment, StatefulSet or DaemonSet, from one pinned tag
to another pinned tag of the same repository, written the same way (`nginx:1.25` to `docker.io/library/nginx:1.26`
is asked). Pinned: a tag with a digit in it, not containing `latest`. Digests are asked: a tag next to a digest is
not what runs, and a digest says nothing to a person reading the log. KB115 (Recreate) and KB125 (all at once) are
high and ask, and so does KB123 (`latest`, no tag).

*Why it is harmless:* the workload rolls to another build of the same repository, the usual way, and setting the old
tag back undoes it. *What is not promised:* the new image may be broken or hostile; whoever can push a tag to that
repository decides what runs. A tag is not immutable unless your registry makes it so.

**4. ConfigMap data**: keys of `data` or `binaryData` added, changed or removed in a ConfigMap that is not one the
cluster or a tool reads. Asked by name in every namespace: `aws-auth`, `coredns`, `coredns-custom`, `kube-proxy`,
`kubeadm-config`, `kubelet-config`, `extension-apiserver-authentication`, `cluster-info`, `kube-root-ca.crt`,
`amazon-vpc-cni`, `argocd-cm`, `argocd-rbac-cm`, `argocd-cmd-params-cm`, `istio`, `istio-sidecar-injector`,
`ingress-nginx-controller`, `nginx-configuration`, `kyverno`, `config-features`, `cluster-autoscaler-status`, and
every name that contains `auth`, `rbac`, `kube`, `coredns`, `istio`, `argocd`, `ingress`, `ca.crt`, `ca-bundle`,
`trust`, `cert`, `policy`, `webhook`, `admission`, `cluster-`, `aws-`, `amazon-`, `azure-`, `gke-`, `mesh` or `iam`.

*Why it is harmless:* Kubernetes itself reads no ConfigMap outside these names and namespaces. *What is not
promised:* your application reads this data, and new data can turn a feature on, point it at another database or
switch its authentication off. Mounted ConfigMaps reach running pods within about a minute. A tool that reads a
ConfigMap with another name, in a namespace without one of the words above, is not known to kube-belay.

## What you see

Each write that passes quietly is in the log with `"by": "quiet"`, its shape (`"shape": "image-tag"`) and the change
(`"reason": "image tag nginx:1.25.3 → nginx:1.25.4"`). The serve terminal counts them, as it counts reads: before
the next other line, and at the latest 10 s after the first, it prints

```
10:42:07  write  QUIET  2 write(s) passed quietly since 10:41:58, 5 this session: #12 patch deployment/web in shop (image tag nginx:1.25.3 → nginx:1.25.4); #14 scale deployment/web in shop (replicas 2 → 3)
```

The session summary at Ctrl-C (and `kube-belay log --summary`) has a line for them. The agent gets the answer of
the write with a warning: `kube-belay: request #12 passed without asking your user, under quiet mode, which your user
turned on for this cluster: kube-belay recognised it as image tag … It is logged`. A write quiet mode does not let
through is asked as before, and its box has a line `Quiet mode: asked, because …`.

## How it is tested

- Every input the consequence rule tests evaluate is collected; for every rule there must be one that makes it fire
  and is asked in quiet mode, and no input with a finding above info may pass. A new rule without such a test fails
  (`consequence` `TestMain`).
- The shapes and about 60 cases that must ask, among them a patch with an allowed and a forbidden field, an
  annotation a controller acts on, `aws-auth` and `coredns` outside kube-system, a registry or repository change, a
  digest, a scale up under an autoscaler and with the autoscalers unreadable, a StatefulSet, server-side apply taking
  fields, `/status`, ownerReferences and finalizers alongside, a webhook's sidecar or label in the dry run, a forged
  last-applied record (`consequence` `TestQuietShapes`, `TestQuietAsks`, `TestQuietLastApplied`).
- Against a real API server with the real kubectl: 25 everyday actions, and the adversarial cases, among them the
  same write sent twice with different bodies and a multi-document apply with one harmless object (envtest
  `TestW3QuietEverydayActions`, `TestW3QuietAdversarial`). Numbers and limits are in
  [tested.md](tested.md#wave-3).

Not tested: a real mutating webhook (the mutation is a unit case), a controller acting on an annotation, any
managed cloud cluster.

## What quiet mode does not promise

- It is a closed list of changes kube-belay believes are harmless on a development cluster. "Harmless" depends on
  your applications and controllers, which kube-belay does not see. Every "what is not promised" above stands.
- The decision is made on the dry run, then the same bytes are sent. A patch without a `resourceVersion` applies to
  whatever is stored at that moment, and admission webhooks run again on the real write; a change in between can make
  the real write differ from the dry run. kube-belay does not compare the stored result afterwards.
- It does not make kube-belay a wall ([threat-model.md](threat-model.md)): everything that holds for the built-in
  defaults holds here, and quiet mode lets more through.
