# `make try`, driven once

A real run of `make try` on 28.11.2026, driven through a pseudo-terminal by `test/drive-try.py`: the keys were typed
into the serve terminal by the script, and kubectl played the agent in a second process. Paths are
shortened (`~`, `<envtest assets>`); nothing else was edited.

This transcript is from before the round-2 fixes. Since then the key line names the request
(`#15 create configmap/cfg-1 in shop. Approve? …`), the `[a]` and `[r]` explanations are in the box, `[r]` covers only
plain kinds (ConfigMaps like these, Services, …) in the same namespace, and the admin kubeconfig is no longer written
to `~/.local/state/kube-belay/try/` (serve reads it from file descriptor 3).

Keys typed, in order: `m` + note `deploy v2 first` (the Service patch); `n` (the scale to 0); `y`, then
`no` at the typed-yes question, then `n` (the PVC delete, which is critical); `n` (the Secret read); `r`
(the first ConfigMap of the apply: yes to the rest of the command); Ctrl-C at the end.

## The serve terminal

```
go build -ldflags "-X github.com/andronaft/kube-belay/internal/cli.Version=7278bd3-dirty" -o bin/kube-belay ./cmd/kube-belay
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

 This is a local API server without a kubelet: pods never really run, so
 exec, logs and port-forward do not work here. Ctrl-C stops everything.
------------------------------------------------------------------------------

kube-belay 7278bd3-dirty
  cluster   envtest (https://127.0.0.1:51945/, Kubernetes v1.34.1)
  proxy     https://127.0.0.1:52125  (session envtest-632fc2)
  rules     built-in defaults: reads pass; Secret reads, writes, exec and port-forward wait for you
            nothing that changes the cluster passes without you
  wait      a held request waits 1m40s, then the agent is told to wait for you
  log       ~/.local/state/kube-belay/try/audit
  agent     export KUBECONFIG=~/.local/state/kube-belay/try/agent.kubeconfig

Run your agent in another terminal with that KUBECONFIG. Approve here. Ctrl-C stops kube-belay.

07:37:57  read   pass   GET pods in shop
07:37:57  read   pass   GET service/web in shop
07:37:57  write  HOLD   #5 patch service/web in shop
──── kube-belay ─ request #5 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete… 
PATCH  service/web in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes:
    spec.selector.app: web → web-v2
  What follows (kube-belay's reading, not the API server's):
    ▲ KB113 Service web changes: selector app=web → app=web-v2; pods behind it: 3 → 0, so traffic to it stops
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:52134
  Approve? [y] yes  [n] no  [m] no, with a note  [d] details m
  note> deploy v2 first
  → REJECTED #5 by you: "deploy v2 first"
07:37:59  write  REJECTED #5 patch service/web in shop
07:38:00  read   pass   GET deployment/web in shop
07:38:00  write  HOLD   #7 scale deployment/web (scale) in shop
──── kube-belay ─ request #7 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete… 
SCALE  deployment/web (scale) in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes:
    spec.replicas: 3 → 0
  What follows (kube-belay's reading, not the API server's):
    ▲ KB114 scales deployment/web from 3 to 0 replicas: all its pods stop
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:52147
  Approve? [y] yes  [n] no  [m] no, with a note  [d] details n
  → REJECTED #7 by you
07:38:01  write  REJECTED #7 scale deployment/web (scale) in shop
07:38:03  write  HOLD   #8 delete persistentvolumeclaim/data-postgres-0 in shop
──── kube-belay ─ request #8 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete… 
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:52158
  Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details y
  This has a critical finding. Type yes and Enter to approve, anything else to go back: no
  (not approved: you typed "no")
──── kube-belay ─ request #8 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete… 
DELETE  persistentvolumeclaim/data-postgres-0 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: the object is deleted.
  What follows (kube-belay's reading, not the API server's):
    ✖ KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
    · KB108 has finalizers kubernetes.io/pvc-protection: it stays Terminating until they finish
  Rule: critical-findings-ask
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:52158
  Approve? [y] then type yes  [n] no  [m] no, with a note  [d] details n
  → REJECTED #8 by you
07:38:05  write  REJECTED #8 delete persistentvolumeclaim/data-postgres-0 in shop
07:38:06  secret pass   #9 list secrets in shop: names only (a table without values or annotations)
07:38:07  secret HOLD   #10 get secret/db-creds in shop
──── kube-belay ─ request #10 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete… 
GET  secret/db-creds in shop
  What goes to the agent: the values of secret/db-creds in shop, in full: names, metadata and values (and so into its model's context).
  (A plain `kubectl get secrets` asks for a table of names and passes without this prompt; this request asked for the objects themselves.)
  Rule: default for sensitive-read requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:52178
  Approve? [y] yes  [n] no  [m] no, with a note n
  → REJECTED #10 by you
07:38:08  secret REJECTED #10 get secret/db-creds in shop
07:38:09  read   pass   GET configmap/cfg-1 in shop
07:38:09  read   pass   GET namespace shop
07:38:09  write  HOLD   #15 create configmap/cfg-1 in shop
──── kube-belay ─ request #15 ─ envtest ─ kubectl/v1.34.1 (darwin/arm64) kubernete… 
CREATE  configmap/cfg-1 in shop
  Dry run on the API server: accepted (dryRun=All, nothing changed yet).
  What changes: a new object is created.
    keys: k
  What follows (kube-belay's reading, not the API server's):
    no known risk found by kube-belay's rules
  Rule: default for write requests (built-in defaults)
  From: kubectl/v1.34.1 (darwin/arm64) kubernetes/93248f9 from 127.0.0.1:52187
  Approve? [y] yes  [n] no  [m] no, with a note  [a] yes to similar  [d] details  [r] yes to this and the rest of this command
  ([a] also lets through, for 10 minutes: create configmaps in shop from kubectl/v1.34.1 (darwin/arm64) kubernete… with no findings)
  ([r] lets through the next writes from this same client connection while it keeps sending; any with a high or critical finding is still asked) r
  → APPROVED #15 by you, and the rest of this command (from 127.0.0.1:52187)
07:38:10  write  APPROVED #15 create configmap/cfg-1 in shop
07:38:10  read   pass   GET configmap/cfg-2 in shop
07:38:10  read   pass   GET namespace shop
07:38:10  write  GRANT    #18 create configmap/cfg-2 in shop: the rest of #15's command (1)
07:38:10  read   pass   GET configmap/cfg-3 in shop
07:38:10  read   pass   GET namespace shop
07:38:10  write  GRANT    #21 create configmap/cfg-3 in shop: the rest of #15's command (2)
07:38:12  read   pass   GET configmap/app-config in shop
07:38:12  write  NO-OP    #23 patch configmap/app-config in shop: the dry run changes nothing
^C
kube-belay stopped. The agent's kubeconfig now points at a closed port: its requests fail with "connection refused" until you start serve again (the kubeconfig path stays the same, so the agent needs no restart).
Last log hash: sha256:cecbc3c3a9952102cd0a9505299df2675d8ebde250ff902f5c55e8a8f9c77ef9
(later, `kube-belay log verify --expect sha256:cecbc3c3a9952102cd0a9505299df2675d8ebde250ff902f5c55e8a8f9c77ef9` shows whether anything was cut from the end of this session's log)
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
Error from server (Forbidden): kube-belay: a person rejected request #5 (patch service/web in shop). Nothing has been changed.
Their note: "deploy v2 first"
What to do now: do not run this again and do not make the same change another way. Tell the user you saw the rejection and ask what they want instead. Reading the cluster (get, describe, logs) still works.

$ kubectl scale deploy/web -n shop --replicas=0
Warning: kube-belay: KB114 scales deployment/web from 3 to 0 replicas: all its pods stop
Error from server (Forbidden): kube-belay: a person rejected request #7 (scale deployment/web (scale) in shop). Nothing has been changed.
They did not leave a note.
What to do now: do not run this again and do not make the same change another way. Tell the user you saw the rejection and ask what they want instead. Reading the cluster (get, describe, logs) still works.

$ kubectl delete pvc data-postgres-0 -n shop --wait=false
Warning: kube-belay: KB102 the data on PersistentVolumeClaim shop/data-postgres-0 is destroyed: volume pv-shop-data (1Gi) has reclaim policy Delete, so the disk and its data are deleted with it; used by pod postgres-0
Error from server (Forbidden): kube-belay: a person rejected request #8 (delete persistentvolumeclaim/data-postgres-0 in shop). Nothing has been changed.
They did not leave a note.
What to do now: do not run this again and do not make the same change another way. Tell the user you saw the rejection and ask what they want instead. Reading the cluster (get, describe, logs) still works.

$ kubectl get secrets -n shop
NAME       TYPE     DATA   AGE
db-creds   Opaque   2      10s

$ kubectl get secret db-creds -n shop -o yaml
Error from server (Forbidden): kube-belay: a person rejected request #10 (get secret/db-creds in shop). Nothing was returned.
They did not leave a note.
What to do now: do not run this again and do not try to read it another way. Tell the user you saw the rejection and ask what they want instead. Reading the cluster (get, describe, logs) still works.

$ kubectl apply -f -   # with three ConfigMaps on stdin
Warning: kube-belay: approved by a person at 07:38:10 (request #15)
configmap/cfg-1 created
Warning: kube-belay: approved by a person as part of the same command as request #15
configmap/cfg-2 created
configmap/cfg-3 created

$ kubectl patch configmap app-config -n shop --type=merge -p '{"data":{"mode":"fast"}}'
Warning: kube-belay: request #23 changes nothing (the dry run stored the same object), so it passed without asking
configmap/app-config patched (no change)
```
