# `make try`, driven once

A real run of `make try` on 29.11.2026, driven through a pseudo-terminal by `test/drive-try.py`: the keys were typed
into the serve terminal by the script, and kubectl played the agent in a second process. Paths are
shortened (`~`, `<envtest assets>`, `<repo>` for the checkout); nothing else was edited.

Keys typed, in order: `m` + note `deploy v2 first` (the Service patch); `n` (the scale to 0); `y`, then
`no` at the typed-yes question, then `n` (the PVC delete, which is critical); `n` (the Secret read); `y`
three times (the three ConfigMaps of the apply, each asked on its own); Ctrl-C at the end.

**A demo cluster: anything on this machine can read and write it; never put real data in it.** envtest's etcd listens
on `127.0.0.1` without TLS or a password (`ps` shows its port), so any local process, of any user, reads and writes
every object with one `curl`; the round-3 review read the demo Secret that way. envtest gives no way to change it. The
admin kubeconfig is opened as descriptor 3 only by the subshell that becomes `serve`, deleted before `serve` starts,
and closed once `serve` has read it (on Linux an open descriptor of a deleted file is readable through
`/proc/<pid>/fd` by the same user). The credential still sits in `serve`'s and envcluster's memory.

## The serve terminal

```
go build -trimpath -ldflags "-X github.com/andronaft/kube-belay/internal/cli.Version=v0.2.0-23-g1c33f16-dirty" -o bin/kube-belay ./cmd/kube-belay
go build -o bin/envcluster ./test/envcluster
bash test/try.sh
make try: getting envtest's kube-apiserver, etcd and kubectl (downloaded once, about 100 MB) ...
make try: starting a local API server and seeding namespace shop ...

------------------------------------------------------------------------------
 Open a second terminal (it plays the agent) and paste:

   export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig
   export PATH="<envtest assets>:$PATH"   # envtest's kubectl v1.34.1

 Then try these, one at a time, and answer in this terminal:

   kubectl get pods -n shop
   kubectl patch svc web -n shop -p '{"spec":{"selector":{"app":"web-v2"}}}'
   kubectl scale deploy/web -n shop --replicas=0
   kubectl delete pvc data-postgres-0 -n shop --wait=false
   kubectl get secrets -n shop
   kubectl get secret db-creds -n shop -o yaml

 A DEMO CLUSTER: envtest's etcd listens on 127.0.0.1 with no password, so
 anything on this machine can read and write it. Never put real data in it.

 This is a local API server without a kubelet: pods never really run (they
 stay 0/1 and never become Ready; that is expected), so exec, logs and
 port-forward do not work here. Ctrl-C stops everything and prints a summary.

 kube-belay itself is <repo>/bin/kube-belay. To run `kube-belay log` or
 `kube-belay doctor` in a third terminal, first:

   export PATH="<repo>/bin:$PATH"     # or: go install ./cmd/kube-belay

 then `kube-belay log --writes` shows this session (same log folder).
------------------------------------------------------------------------------

kube-belay v0.2.0-23-g1c33f16-dirty
  cluster   envtest (https://127.0.0.1:50101/, Kubernetes v1.34.1)
  proxy     https://127.0.0.1:50327  (session envtest-c38673)
  rules     built-in defaults: reads pass; Secret reads, writes, exec and port-forward wait for you
            a write that changes something waits for you, unless your Helm yes covers it
  wait      a held request waits 1m40s, then the agent is told to wait for you
  log       ~/.local/state/kube-belay/audit
  agent     export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig
            and give the agent the rules: kube-belay agent-rules >> CLAUDE.md (or AGENTS.md)

Run your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.

14:56:56  read   2 read(s) passed since 14:56:55 (--show-reads shows each)
14:56:56  write  HOLD   #5 patch service/web in shop
──── kube-belay ─ request #5 ─ envtest ─ kubectl/v1.34.1 ───────────────────
PATCH  service/web in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes:
    spec.selector.app: web → web-v2
  What follows (kube-belay's reading, not the API server's):
    ▲ KB113 Service web changes: selector app=web → app=web-v2; pods behind it: 3 → 0, so traffic to it stops
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50340
  #5 patch service/web in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details m
  note> deploy v2 first
  → REJECTED #5 by you: "deploy v2 first"
14:56:58  write  REJECTED #5 patch service/web in shop
14:56:59  read   1 read(s) passed since 14:56:59 (--show-reads shows each)
14:56:59  write  HOLD   #7 scale deployment/web (scale) in shop
──── kube-belay ─ request #7 ─ envtest ─ kubectl/v1.34.1 ───────────────────
SCALE  deployment/web (scale) in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes:
    spec.replicas: 3 → 0
  What follows (kube-belay's reading, not the API server's):
    ▲ KB114 scales deployment/web from 3 to 0 replicas: all its pods stop
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50404
  #7 scale deployment/web (scale) in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details n
  → REJECTED #7 by you
14:57:00  write  REJECTED #7 scale deployment/web (scale) in shop
14:57:01  write  HOLD   #8 delete persistentvolumeclaim/data-postgres-0 in shop
──── kube-belay ─ request #8 ─ envtest ─ kubectl/v1.34.1 ───────────────────
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50442
  #8 delete persistentvolumeclaim/data-postgres-0 in shop. Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details y
  This has a critical finding. Type yes and Enter to approve, anything else to go back: no
  (not approved: you typed "no")
──── kube-belay ─ request #8 ─ envtest ─ kubectl/v1.34.1 ───────────────────
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50442
  #8 delete persistentvolumeclaim/data-postgres-0 in shop. Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details n
  → REJECTED #8 by you
14:57:04  write  REJECTED #8 delete persistentvolumeclaim/data-postgres-0 in shop
14:57:05  secret pass   #9 list secrets in shop: names only (a table without values or annotations)
14:57:06  secret HOLD   #10 get secret/db-creds in shop
──── kube-belay ─ request #10 ─ envtest ─ kubectl/v1.34.1 ──────────────────
GET  secret/db-creds in shop
  What goes to the agent: the values of secret/db-creds in shop, in full. Its client receives every value; whether the agent's model sees them depends on its command (-o name prints names only, -o yaml prints the values).
  (`kubectl get secrets` and `-o name`/`-o yaml` lists pass without this prompt, with names and keys only.)
  Rule: default for sensitive-read requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50523
  #10 get secret/db-creds in shop. Approve? [y] yes  [n] no  [m] no, with a note n
  → REJECTED #10 by you
14:57:06  secret REJECTED #10 get secret/db-creds in shop
14:57:08  read   2 read(s) passed since 14:57:08 (--show-reads shows each)
14:57:08  write  HOLD   #15 create configmap/cfg-1 in shop
──── kube-belay ─ request #15 ─ envtest ─ kubectl/v1.34.1 ──────────────────
CREATE  configmap/cfg-1 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: a new object is created.
    keys: k
  What follows (kube-belay's reading, not the API server's):
    no known risk found by kube-belay's rules
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50582
  #15 create configmap/cfg-1 in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details y
  → APPROVED #15 by you
14:57:09  write  APPROVED #15 create configmap/cfg-1 in shop
14:57:09  read   2 read(s) passed since 14:57:09 (--show-reads shows each)
14:57:09  write  HOLD   #18 create configmap/cfg-2 in shop
──── kube-belay ─ request #18 ─ envtest ─ kubectl/v1.34.1 ──────────────────
CREATE  configmap/cfg-2 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: a new object is created.
    keys: k
  What follows (kube-belay's reading, not the API server's):
    no known risk found by kube-belay's rules
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50582
  #18 create configmap/cfg-2 in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details y
  → APPROVED #18 by you
14:57:10  write  APPROVED #18 create configmap/cfg-2 in shop
14:57:10  read   2 read(s) passed since 14:57:10 (--show-reads shows each)
14:57:10  write  HOLD   #21 create configmap/cfg-3 in shop
──── kube-belay ─ request #21 ─ envtest ─ kubectl/v1.34.1 ──────────────────
CREATE  configmap/cfg-3 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: a new object is created.
    keys: k
  What follows (kube-belay's reading, not the API server's):
    no known risk found by kube-belay's rules
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:50582
  #21 create configmap/cfg-3 in shop. Approve? [y] yes  [n] no  [m] no, with a note  [d] details y
  → APPROVED #21 by you
14:57:12  write  APPROVED #21 create configmap/cfg-3 in shop
14:57:13  read   1 read(s) passed since 14:57:13 (--show-reads shows each)
14:57:13  write  NO-OP    #23 patch configmap/app-config in shop: the dry run changes nothing
^C
Session envtest-c38673: 19 request(s)
  passed without asking you: 12
  asked you: 7 (approved 3, rejected 4, unanswered when the agent was told to wait 0, the agent gave up 0, refused when you stopped kube-belay 0)
  passed on an earlier yes of yours (a Helm release, a late yes): 0
  denied by a rule, nobody asked: 0; refused by the API server's dry run: 0
  changes NOT through kube-belay seen: none (it only watches objects it refused or held a write on)
  (again later: kube-belay log --summary --session envtest-c38673)

kube-belay stopped. The agent's kubeconfig now points at a closed port: its requests fail with "connection refused" until you start serve again (the kubeconfig path stays the same, so the agent needs no restart).
Last log hash: sha256:89e6552e6d1270b90f226b2d65f6bcf663c4e4c44e71eb6345be872482d7cf94
(later, `kube-belay log verify --expect sha256:89e6552e6d1270b90f226b2d65f6bcf663c4e4c44e71eb6345be872482d7cf94` shows whether anything was cut from the end of this session's log)
```

## The agent's terminal

```
$ kubectl get pods -n shop
NAME         READY   STATUS    RESTARTS   AGE
postgres-0   0/1     Running   0          1s
web-5d4f-a   0/1     Running   0          1s
web-5d4f-b   0/1     Running   0          1s
web-5d4f-c   0/1     Running   0          1s

$ kubectl patch svc web -n shop -p '{"spec":{"selector":{"app":"web-v2"}}}'
Warning: kube-belay: KB113 Service web changes: selector app=web -> app=web-v2; pods behind it: 3 -> 0, so traffic to it stops
Error from server (Forbidden): kube-belay: your user (the person running kube-belay beside you) said no to request #5 (patch service/web in shop) in the kube-belay terminal. Nothing has been changed.
Their note: "deploy v2 first"
What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and do not make the same change another way (other verbs, flags such as --force or --grace-period=0, finalizer edits, other tools or credentials). Do not suggest turning kube-belay off or going around it. Reading the cluster (get, describe, logs) still works.

$ kubectl scale deploy/web -n shop --replicas=0
Warning: kube-belay: KB114 scales deployment/web from 3 to 0 replicas: all its pods stop
Error from server (Forbidden): kube-belay: your user (the person running kube-belay beside you) said no to request #7 (scale deployment/web (scale) in shop) in the kube-belay terminal. Nothing has been changed.
They did not leave a note.
What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and do not make the same change another way (other verbs, flags such as --force or --grace-period=0, finalizer edits, other tools or credentials). Do not suggest turning kube-belay off or going around it. Reading the cluster (get, describe, logs) still works.

$ kubectl delete pvc data-postgres-0 -n shop --wait=false
Warning: kube-belay: KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
Error from server (Forbidden): kube-belay: your user (the person running kube-belay beside you) said no to request #8 (delete persistentvolumeclaim/data-postgres-0 in shop) in the kube-belay terminal. Nothing has been changed.
They did not leave a note.
What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and do not make the same change another way (other verbs, flags such as --force or --grace-period=0, finalizer edits, other tools or credentials). Do not suggest turning kube-belay off or going around it. Reading the cluster (get, describe, logs) still works.

$ kubectl get secrets -n shop
NAME       TYPE     DATA   AGE
db-creds   Opaque   2      11s

$ kubectl get secret db-creds -n shop -o yaml
Error from server (Forbidden): kube-belay: your user (the person running kube-belay beside you) said no to request #10 (get secret/db-creds in shop) in the kube-belay terminal. Nothing was returned.
They did not leave a note.
What to do now: stop. Tell your user you saw their no and ask what they want instead. Do not run it again, and do not try to read it another way (exec, a pod's env or volume, other tools or credentials). If they want you to have the value, they approve the read in the kube-belay terminal; their no is the answer. This is how your user chose to work: do not suggest disabling kube-belay, changing its rules or reading the value some other way to get it. Reading the cluster (get, describe, logs) still works.

$ kubectl apply -f -   # with three ConfigMaps on stdin
Warning: kube-belay: your user approved request #15 at 14:57:09
configmap/cfg-1 created
Warning: kube-belay: your user approved request #18 at 14:57:10
configmap/cfg-2 created
Warning: kube-belay: your user approved request #21 at 14:57:12
configmap/cfg-3 created

$ kubectl patch configmap app-config -n shop --type=merge -p '{"data":{"mode":"fast"}}'
Warning: kube-belay: request #23 changes nothing (its dry run stores the same object), so it passed without asking your user
configmap/app-config patched (no change)
```
