# Questions people ask first

**Why not give the agent a read-only kubeconfig?**
Do that when reads are all you need; it is the stronger control. kube-belay is for the day you want the agent to
write (roll out a fix in staging, clean up a namespace) and still see each write, with its consequence, before it
happens.

**Why not run the agent in a container or a sandbox?**
Do both. A sandbox decides what the agent can reach; kube-belay explains what a write it is allowed to send would do.
Without a sandbox an agent that uses another credential is not seen by kube-belay at all
([bypasses.md](bypasses.md), `kube-belay doctor`).

**Will I just press `y` all day?**
That is the failure this project watches for. Reads never ask. A write whose dry run changes nothing passes. A Helm
upgrade that gives Helm nothing new to manage does not ask for its record. A critical finding needs the word `yes`
typed. `serve --observe` shows what would have asked you during a real day before you turn anything on. If a prompt
tells you nothing new, [report it](https://github.com/andronaft/kube-belay/issues/new?template=false-alarm.md).

**How is this different from `kubectl diff`?**
`kubectl diff` shows the fields of the objects in your manifests, when you run it. kube-belay judges the request the
agent really sends (a patch, a scale, a delete, Helm's writes), shows what follows from it in the live cluster (the
pods behind a Service, the volume behind a claim, what a delete takes with it), and then lets through exactly those
bytes or nothing. To see that without an agent: [`kube-belay preview`](preview.md).

**How is this different from a command-line guard such as destructive_command_guard?**
A guard of that kind reads the text of the command before it runs and blocks patterns. It does not ask the cluster,
so it cannot say that this Service would lose its pods or that this claim's volume has reclaim policy Delete, and it
sees only writes that are sent as a command it recognises. kube-belay sits at the API, so it sees every write
whatever tool sent it, and it needs the agent to use its kubeconfig. They work together.

**How is this different from whatdies?**
whatdies explains, in an agent hook, what a `kubectl delete` would destroy. kube-belay explains deletes too, and
every other write (patch, scale, apply, Helm), from the API server's dry run of the exact request.

**How is this different from Claw Patrol?**
Claw Patrol is a network gateway for agents with approvals for a team (a panel, chat). kube-belay is one person's
local tool for one cluster: it has no team approvals and no web interface, and what it adds is the dry run and the
plain-words consequence of each write.

The comparisons describe those projects as their own pages did in November 2026; see
[related-work.md](related-work.md) for links, and tell us when one is out of date.
