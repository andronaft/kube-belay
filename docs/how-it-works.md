# How kube-belay works

The mechanics in more detail than the README. The design behind them is
[design.md](design.md); what is proven and how is [tested.md](tested.md); the review findings that shaped several of
these rules are in [history.md](history.md).

## The path of a request

<p align="center"><img src="img/where-it-sits.svg" alt="kube-belay sits on your machine between the AI agent and the Kubernetes API server: the agent has only a session kubeconfig, kube-belay keeps your real credentials, reads pass, writes are dry-run and wait for your yes in your terminal, the agent gets the answer or a 403 that says why, and every decision goes to a hash-chained audit log" width="900"></p>

One write, step by step:

<p align="center"><img src="img/one-write.svg" alt="The path of one write: the agent's request, a dry run of the same bytes with dryRun=All, the blast radius of a delete, consequences in plain words from rules in code, then belay.yaml decides allow, ask or deny; on ask the prompt appears in your terminal, y dry-runs again and forwards the same bytes, n returns a 403 with your note" width="900"></p>

And when nobody is at the keyboard:

<p align="center"><img src="img/no-answer.svg" alt="Timeline: the write is held; after 100 seconds the agent is told the request waits for its user and stops; your yes, whenever you are back, gives a one-time pass for that exact request; the agent's retry of the same command within 15 minutes of your yes passes once, anything else is asked again" width="900"></p>

The same in text:

```
agent ──kubectl / helm / client-go──▶ kube-belay on 127.0.0.1 (session token)
                                        │ reads, watches, discovery ─────────────────────▶ API server
                                        │ writes:
                                        │  1. read the object as it is now
                                        │  2. replay the exact request with dryRun=All ──▶ API server
                                        │  3. deletes: blast radius (owner refs, PVC → PV, pods, Services)
                                        │  4. consequence rules KB101…KB155 → findings in plain words
                                        │  5. belay.yaml → allow / ask / deny
                                        │  6. ask: the prompt in YOUR terminal, request held
                                        ▼
                     approved: the same bytes go to the API server
                     rejected / denied / held too long: HTTP 403 with a message for the agent
```

## What passes without you

With the built-in rules, reads pass, and the only writes that pass without you are ones whose dry run stores exactly
the object that is already there, the agent's own dry runs, the writes you cover with `[r]`, and, after you
approve a release's record read, that client's reads of the release's records and its record writes that change only
a record's status (all below). Secret values, exec, port-forward and every other write wait for you, Helm record
writes that change what a release manages or runs included; token requests (TokenRequest, certificate approval,
service-account and bootstrap token Secrets) and impersonation are refused.

## Interception

Interception is a local HTTPS reverse proxy, nothing else. It works for every client that uses a kubeconfig.

## Credentials

Your kubeconfig context is loaded with client-go (`clientcmd`, `rest.TransportFor`), the code kubectl uses for client
certificates, tokens and exec plugins. An exec plugin is proven mechanically, on envtest and kind, with a simulated
plugin (a test binary that prints an ExecCredential with a short-lived token: it ran again after expiry, and a failing
plugin gave the agent kube-belay's "could not reach the API server" text); real cloud plugins (`aws eks get-token`,
`gke-gcloud-auth-plugin`, `kubelogin`) and interactive ones are not tested ([tested.md](tested.md), A10). The agent's `Authorization` header is removed before anything goes
upstream; requests without the session token get 401 and never reach the cluster.

## Approval

Approval happens only in the terminal that runs `serve`. There is no socket, URL, file or command the agent could use
to approve; the only way is a keypress in that terminal. Keys typed before a prompt appears, or in the 0.4 s after it,
are thrown away; a critical finding needs `y` and then the word `yes`. What the prompt shows and every key are in
[prompts.md](prompts.md).

## The approved request is the one that runs

kube-belay buffers the agent's request, dry-runs those bytes and forwards those bytes. After your yes it dry-runs them
again; if what you were shown changed while you were reading (the fields with their whole values, the findings), you
are asked again. A controller updating `.status` does not count as a change. A retry of a held request joins the ask
on screen only when its dry run shows the same.

## Held too long

Default 100 s, under Claude Code's 2-minute Bash timeout: the agent gets a 403 that says the request waits for a
person. Your later "yes" is kept for 15 minutes and lets the *exact same* request through once, if it still does the
same. kube-belay never answers 429 or 503, because client-go retries those by itself (tested: one 429 became 11
requests).

An eviction that a PodDisruptionBudget does not allow right now (the API server's dry run answers 429) is answered
with a 403 that names the budget, without asking you; `kubectl drain` then stops instead of retrying. A 429 without
the budget's cause or message (throttling) is still KB152 "could not preview", and asked.

## `kubectl drain`

The cordon is an ordinary write to the node, and asked. Each eviction is shown as `EVICT pod/<name> (eviction)` and
judged as a delete of that pod (KB104, KB105…), with which controller starts a new one. `[r]` is not
offered for it. An eviction a budget refuses is answered as above.

## No prompt when nothing changes

A write whose dry-run answer is exactly the stored object (compared field by field, list order, empty selectors and
annotations included; only `resourceVersion` and managedFields timestamps are left out) passes and is logged. The
decision is made on the dry run and the request is then forwarded as it is: a patch without a `resourceVersion`
applies to whatever is stored at that moment, so a controller's change in between can make it a real write, and the
real call runs admission webhooks again. That window is not closed in v0.1.

## One answer for plain writes of one command: `[r]`

`[r]` approves this write and up to 20 more **creates of new** ConfigMaps, ServiceAccounts, Events and ClusterIP
Services without externalIPs in the same namespace from the same client connection, each with no finding above info,
each printed in the serve terminal; it ends after 10 s without a write or after 2 minutes. Not names the cluster gives
meaning to: a new Service `kubernetes` or `kube-dns`, a ConfigMap `kube-root-ca.crt`, a ServiceAccount `default` are
asked (the kubelet gives the address of a Service `kubernetes` to every new pod of the namespace as the API
server's). A new ClusterIP Service whose selector matches pods that already run is still covered: it adds an
in-cluster name for those pods and moves no existing traffic. Everything else is asked on its own: changes to
existing objects, deletes, every other kind (pods and workloads, RBAC, Secrets, PVCs, Ingresses, HPAs, PDBs,
EndpointSlices, Endpoints, Gateway API objects, custom resources), anything with a finding, and **anything in
`kube-system`, `kube-public` or `kube-node-lease`**, where `[r]` and a batch yes are not offered at all. Writes from
one client that wait at the same time are shown as one list, the dangerous first, with their changed fields and ⚠
facts.

There was a second key, `[a]` ("yes to similar writes for 10 minutes"). It was removed in v0.3: a yes covers the
request it answers. `[r]` stays: the quiet mode that was to replace it was tried and not shipped
([design.md](design.md#tried-not-shipped-quiet-mode)).

## Secret names are not Secret values

`kubectl get secrets` asks for a table of names. kube-belay forwards it so that the API server can only answer with a
table (the plain fallback is removed), strips each row down to name, namespace, labels and age (annotations can hold
every value), and lets it through without asking. A plain list (`kubectl get secrets -o name`, `-o yaml`, `-o json`,
which send the same request) also passes without asking, with every value and annotation emptied and a warning that
says so. A single Secret (`get secret db -o yaml`), a watch and Helm's release-record lists are asked, and the prompt
says honestly that the client receives the values and that whether the agent's model sees them depends on its
command. **Every other answer on a Secret** (a write you approved, the agent's own `--dry-run=server`, a no-op)
reaches the agent with its values emptied (keys kept) and its annotation values emptied, and a warning says so:
approving a change to a Secret is not approving that the agent reads it. Every Secret whose values were removed
carries the annotation `kube-belay.dev/values-removed`. **Writing such a Secret back is refused** without asking (with
the mark in it, the write would erase the stored values), and the agent is told to patch only the fields it means.
Any write that empties, shortens or removes a stored Secret value is the high finding KB135 ("this write ERASES the
value of data.password (11 bytes → empty)"), and the diff shows lengths, never values. Helm release records
(`sh.helm.release.v1.*`) are labelled as Helm bookkeeping in the prompt.

## One review per Helm command

Helm keeps its release records as Secrets (`sh.helm.release.v1.<release>.v<N>`, type `helm.sh/release.v1`) and reads
and writes them around every install, upgrade and uninstall. Helm's first request of each command is a read of the
release's records; its prompt says that **Helm release records contain the chart's values, which may include
passwords, and that the agent's Helm will read them**, and names the records and any other Secret the list would
select. After your yes, that connection's record reads for that release and namespace pass, and so do its record
writes that **change only a record's status** (Helm's pending → deployed, deployed → superseded, uninstalling) and its
record deletes, each printed as one `HELM` line, until the connection is quiet for 30 s (10 minutes at most). "That
connection" is whatever client sends on it: kube-belay cannot tell Helm from a program that says it is Helm. So a
record write that gives Helm something new to act on is asked on its own: kube-belay decodes the record (base64, gzip,
JSON) and the high finding KB154 says that **this record tells Helm (yours too, next time you run it) to manage,
delete or run** what it lists, with the objects (kind, namespace, name) and the hooks (event, kind, name). That
matters because Helm acts on the stored record later, with whoever runs it: your own `helm upgrade` deletes listed
objects the new chart lacks, `rollback` re-applies them, `uninstall` deletes them and runs the hooks. A record
kube-belay cannot read, or whose name, labels and content disagree, is asked too.

A record create that follows a stored revision of the same release (what every upgrade and rollback writes) is
compared with that revision, which kube-belay reads itself. The same objects and the same hooks (the labels of a
hook's object aside: every chart version changes `helm.sh/chart`) is an info finding and passes on the grant: no new
object for Helm to manage or delete, no new hook to run. The finding names the objects whose text differs. Objects that are no longer listed are a warning. It stays high, and is
asked, when the new revision adds an object, adds or changes a hook, changes an RBAC object or how a Service is
exposed, or holds a pod spec that newly reaches its node (privileged, host namespaces, hostPath: what a rollback to
it would re-apply). Not compared:
the rest of the manifests' text. A forged revision with the same object names and other content in them passes as
info; your own `helm rollback` to that revision would apply it. Only genuine records (the name, the type, the namespace) reach Helm with their
values: any other Secret is removed from the answer. The grant starts from nothing else: not from a chart object's
annotation, a label, or the User-Agent. `helm install`, `upgrade` and `uninstall` of `helm create`'s chart
(ServiceAccount, Service, Deployment, a test hook) ask **11 times** (10 with `[r]`): each command's first record read,
the install's record create (the release-level review: it lists the chart's objects and hooks), the objects, and
every delete. `helm rollback` asks 2 (the read and the Deployment). kube-belay does not
check that a record's objects are the ones you approve one by one afterwards; you see the list once, in the record
create's box.

## A desktop notification: `--notify`

The prompt is in the terminal that runs `serve`, and its bell is easy to miss from an IDE. `kube-belay serve --notify`
also shows a desktop notification for every prompt (macOS: `osascript`; Linux: `notify-send`):
`#12 PATCH deployment/web in shop (high) waits for your answer in the kube-belay terminal`. It names the request and
the worst severity, never the findings' text, and you still answer in the terminal. The object's name comes from the
agent, so the text is built from a fixed sentence, with control and bidi characters made visible and quotes and
markup characters replaced, and it reaches the notifier as an argument: never through a shell, a script or markup.

## Changes made around kube-belay are noticed afterwards

For an hour after it refuses or holds a write, serve reads that object again now and then with your credentials, and
prints `… was deleted NOT through kube-belay` when it changed some other way. It sees only objects it refused or held
a write on (50 at most: objects you or a rule refused are kept before ones that were only held, and when the list is
full of refused ones serve says it is not watching the next). A later write through kube-belay first compares what
its dry run read with what was seen before, so it does not hide an earlier change; a write to a subresource
(`/scale`, `/status`) is not compared, because its dry run reads the subresource, so a change made around kube-belay
before an approved scale is not seen; after a write that changes nothing
the baseline stays; a change made around kube-belay between a write that does change something and the next read is
not seen. Kinds without a generation (ConfigMaps, Services, Nodes) count a change of content, not of status.

## Many asks in a short time

When the agent raises more than 10 asks in a minute, the box says so and offers `[p]`: no to this one, and every
request that would ask you is refused for 5 minutes, with a text that tells the agent to stop and talk to you.
The agent is not told the count: on ordinary Helm work kube-belay's own prompts reach it within one command.
