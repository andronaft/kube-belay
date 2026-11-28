# Contributing

Thanks for looking. kube-belay is small on purpose; changes that keep it small and honest are the easiest to take.

## Before you start

- Open an issue for anything bigger than a fix, so we can agree on the approach first.
- New consequence rules are welcome. A rule is deterministic code over facts (the dry-run answer, the live object,
  the blast radius). No rule may depend on a model, a network service other than the API server, or guesswork.
- Every rule ships with tests that make it fire and tests that show it stays quiet when it should. A rule without a
  test is not merged.

## Build and test

Go 1.26 or newer.

```bash
make test           # unit tests and proxy tests (no cluster)
make e2e-envtest    # a real kube-apiserver + etcd + kubectl from setup-envtest (no Docker)
make vet            # go vet, also with -tags belaydemo, and gofmt
```

`make e2e-kind` runs the scripted demo on kind with checks; it needs Docker.

## Style

- Plain words in every message, for the person and for the agent. Say what happened, why, and what to do instead.
- Messages to the agent never suggest another context, credential or tool.
- Anything that comes from the agent or the cluster and reaches the terminal goes through `consequence.SafeText`.
- Keep packages under `internal/`; there is no public Go API yet.
- Small commits with clear messages. Run `make vet test` before you push.

## Licence

By contributing you agree that your contribution is licensed under Apache-2.0, like the rest of the project.
