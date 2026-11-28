# Related work

Other projects in this space, each with a different approach:

- [kbouncer](https://github.com/trsreagan3/kbouncer): a local API proxy with verb rules and an audit trail.
- [kubectl-guard](https://github.com/lockhinator/kubectl-guard): a kubectl wrapper; approval needs a fresh OS authentication.
- [whatdies](https://github.com/somaz94/whatdies): an agent hook that explains what a kubectl delete would destroy.
- [opsgate](https://github.com/gkdis6/opsgate): an MCP server where a person approves planned operations with a passkey.
- [kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server): read-only modes and confirmation rules for its own tools.
- [Claw Patrol](https://github.com/denoland/clawpatrol): a network gateway for agents that can pause Kubernetes calls.
- [twokey](https://github.com/tranhoangtu-it/twokey): a local proxy that holds destructive cloud API calls for approval.
- [kubectl-confirm](https://github.com/brianpursley/kubectl-confirm): dry-run, diff and confirm, for people at the keyboard.
- [destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard): command-line pattern checks for agents.

By the same author: [k8s-guardian](https://github.com/andronaft/k8s-guardian) checks manifests before they reach the
cluster; kube-belay's update-diff core is adapted from it.
