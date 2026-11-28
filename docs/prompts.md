# What you see when a write is held

The prompt in the `serve` terminal, and the keys that answer it. Both boxes are from the real `make try` run in
[try.md](try.md).

## A Service change

```
──── kube-belay ─ request #5 ─ envtest ─ kubectl/v1.34.1 ───────────────────
PATCH  service/web in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes:
    spec.selector.app: web → web-v2
  What follows (kube-belay's reading, not the API server's):
    ▲ KB113 Service web changes: selector app=web → app=web-v2; pods behind it: 3 → 0, so traffic to it stops
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:65210
  #5 patch service/web in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details
```

In the same run, `m` and a note were typed in the serve terminal:

```
  note> deploy v2 first
  → REJECTED #5 by you: "deploy v2 first"
```

What the agent's terminal printed is in [agent-messages.md](agent-messages.md#a-rejection-with-a-note).

## A PVC delete

Deleting a PVC whose volume has reclaim policy Delete, from the same `make try` run:

```
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:65232
  #8 delete persistentvolumeclaim/data-postgres-0 in shop. Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details
```

## Creates

A create names the object and the facts that matter: images, replicas, service account, ports, mounted Secrets, and
a `⚠` line for privileged containers, `hostPath`, `hostNetwork`/`hostPID`/`hostIPC`, added capabilities and root
users. Privileged containers, host namespaces, `hostPath` and dangerous capabilities are also the high finding KB141.

## Keys

`y` yes (with a critical finding, `y` and then the word `yes`), `n` no, `m` no with a note for the agent, `d` the
details (the whole request body, every exec argument), `r` yes to this and the rest (see
[how-it-works.md](how-it-works.md#one-answer-for-plain-writes-of-one-command-r-and-a)), `p` no and pause the agent
(only during a burst of asks, see [how-it-works.md](how-it-works.md#many-asks-in-a-short-time)), and `a` yes to
similar writes for 10 minutes: same verb, resource, namespace and client **and the same finding ids**, offered only
for writes that are not deletes, not RBAC, admission, CRDs or nodes, not in `kube-system`, `kube-public` or
`kube-node-lease`, and have no finding at or above high; the box says what each covers. The key line names the
request it answers (`#5 delete persistentvolumeclaim/data in shop. Approve? …`), and lines about other requests wait
until you have answered.

## Text from the agent or the cluster

Text that comes from the agent or the cluster is shown with its control, bidi, zero-width and other invisible
characters (Hangul fillers, tag characters, non-ASCII spaces) as visible escapes (`\x1b`, `‮`, `ㅤ`), and a
newline in a key or value never starts a line, so it cannot fake or hide parts of the prompt.
