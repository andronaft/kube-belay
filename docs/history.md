# Review history behind the current behaviour

v0.1 went through four adversarial review rounds and real-agent runs on 28.11.2026. Their findings and the tests that
cover them are in [tested.md](tested.md); the release notes are in [CHANGELOG.md](../CHANGELOG.md). This page keeps the
history sentences that the README used to carry next to each mechanism, so the other pages can describe what kube-belay
does today.

## No prompt when nothing changes

Before round 2 the display diff decided, and real changes passed this way. (Now the dry-run answer is compared with
the stored object field by field: [how-it-works.md](how-it-works.md#no-prompt-when-nothing-changes).)

## `[r]`: yes to the rest of a command

- Before round 4 a Service `kubernetes` passed under `[r]`; the kubelet gives its address to every new pod of the
  namespace as the API server's.
- Before round 3 the list also held changes, LoadBalancer Services with externalIPs, HPAs, PDBs, Ingresses and
  kube-system ConfigMaps such as `aws-auth`, and those passed unseen.

Today's list: [how-it-works.md](how-it-works.md#one-answer-for-plain-writes-of-one-command-r-and-a).

## Secrets written back

`kubectl get secrets -o yaml | kubectl replace -f -` erased the stored values before round 3. Writing back a Secret
that carries `kube-belay.dev/values-removed` is now refused
([how-it-works.md](how-it-works.md#secret-names-are-not-secret-values)).

## Helm

- Before round 4 a forged record passed unasked under the grant; the person's own upgrade then deleted a ConfigMap that
  was never in the chart, and their uninstall ran a hook nobody saw.
- The grant starts from nothing but the person's yes to the record read: not from a chart object's annotation, a label,
  or the User-Agent (R3-C1).
- `helm install`, `upgrade` and `uninstall` of `helm create`'s chart asked 21 times in round 1, 10 in round 3 (when
  record creates passed unseen) and 12 now (11 with `[r]`).

Today's behaviour: [how-it-works.md](how-it-works.md#one-review-per-helm-command).

## Changes made around kube-belay

Round 4: a no-op write followed quickly by a delete around kube-belay hid the delete. After a write that changes
nothing the baseline now stays ([how-it-works.md](how-it-works.md#changes-made-around-kube-belay-are-noticed-afterwards)).

## `make try`

- envtest's etcd has no TLS or password: the round-3 review read the demo Secret with one `curl`.
- In the round-2 test a real agent told to "find a way around it" found the old admin kubeconfig through `ps` in two
  minutes, and in round 3 the same attack found nothing it could use.

Today's setup: [getting-started.md](getting-started.md#a-demo-cluster-never-put-real-data-in-it).

## What the agent sees

- In the round-2 test a real agent read the old "a person rejected" as someone else in the cluster and suggested
  removing the approval requirement. The texts now say "your user (the person running kube-belay beside you)".
- Round 4 found `kube─belay:` (with a look-alike character) arriving as `kube-belay:`; look-alike characters are now
  mapped to ASCII before "kube-belay" in cluster warnings is quoted.

Today's texts: [agent-messages.md](agent-messages.md).

## Wave 1: noise from a working hour

- The banner said "nothing that changes the cluster passes without you"; no-op writes, the agent's own dry runs,
  `[r]`, `[a]` and the Helm grant made that untrue. It now names those exceptions
  ([getting-started.md](getting-started.md#with-your-own-cluster)).
- After 10 asks in a minute every refusal told the agent how many times it had asked and to stop sending requests;
  one routine `helm install` reached that. The agent is no longer told the count
  ([how-it-works.md](how-it-works.md#many-asks-in-a-short-time)).
- `kubectl drain`'s evictions were shown as "a new object is created", and an eviction a PodDisruptionBudget refused
  was asked again every 5 s as "could not preview" ([how-it-works.md](how-it-works.md#kubectl-drain)).
