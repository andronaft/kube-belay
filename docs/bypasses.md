# Limits, and closing the easy bypasses

kube-belay is a seat belt, not a wall. The full analysis is the [threat model](threat-model.md); this page is the
short version and what you can do about the easy ways around it.

## What kube-belay is not

- **Not a security boundary.** If the agent runs as your user, it can read your other kubeconfigs, mint new
  credentials with `aws`/`gcloud`/`az`, or stop kube-belay. Run the agent in a sandbox that holds only the kube-belay
  kubeconfig if you need a wall. `kube-belay doctor` lists the easy ways around it on your machine.
- **Not a replacement for RBAC.** Give the identity behind kube-belay the least power that does the job; kube-belay
  adds review on top, it does not take power away.
- **Not a GitOps gate.** Changes that reach the cluster through git and Argo CD / Flux never pass through it.
- **Not a full simulator.** A dry run shows what the API server would store, not what controllers, operators, Helm
  hooks or your app do next. kube-belay explains the next step for common cases (owner references, PVC reclaim
  policy, pods behind a Service), and says so when it could not see everything.
- **Not an in-cluster admission controller.** It sees only traffic sent through it, from one machine.
- **Not AI.** Verdicts come from rules and code, never from a model.

Nothing is installed in the cluster.

## Closing the easy bypasses

```bash
kube-belay doctor
```

lists what an agent on this machine could use instead of kube-belay: readable kubeconfigs and their contexts (in
`~/.kube`, in `$KUBECONFIG`, in the current folder and in kube-belay's own state folder), the kubeconfig named on a
running `serve` command line (`ps` shows it to the agent), admin files envtest left in the temporary folder,
credential plugins that mint tokens, shell profiles that set `KUBECONFIG`, cloud CLIs with saved sign-ins, a reachable
Docker socket, `KUBECTL_EXTERNAL_DIFF`. It prints file and context names only, never a credential. It cannot list
everything: an agent that runs as your OS user can always find credentials on disk or in a process's memory, and
kube-belay does not prevent that. The real fix is to run the agent in a container, VM or separate user that has only
kube-belay's kubeconfig.

The agent's own deny rules (a fence, not a wall) are in [agents.md](agents.md#3-deny-rules-in-the-agents-own-settings-a-fence-not-a-wall).
