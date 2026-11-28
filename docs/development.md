# Development

```bash
make test          # unit tests and the proxy against a fake API server
make e2e-envtest   # a real kube-apiserver, etcd and kubectl, no Docker
make e2e-kind      # the scripted demo on kind, with checks (Docker)
```

`make envcluster` starts the local API server of `make try` on its own. `make demo` runs the scripted demo on kind:
`demo/agent.sh` is a **script** that plays the agent, and the answers come from `demo/answers.txt`, which only a special
demo build (`-tags belaydemo`) can read. Normal builds have no file-based approval.
[design.md](design.md) is the design, [threat-model.md](threat-model.md) the threat model,
[tested.md](tested.md) what is proven and how. Contributing: [CONTRIBUTING.md](../CONTRIBUTING.md). Security
reports: [SECURITY.md](../SECURITY.md).
