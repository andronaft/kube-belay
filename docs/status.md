# Status of v0.1.0 in detail

The README has the short version. The evidence behind every line is [tested.md](tested.md).

**v0.1.0, a first pre-release.** Archives for darwin and linux (amd64 and arm64) with `checksums.txt` are on the
[releases page](https://github.com/andronaft/kube-belay/releases); they are built with `.goreleaser.yaml` on the
author's machine, not in CI, and are not signed. Or build it from source
(`go install github.com/andronaft/kube-belay/cmd/kube-belay@latest` with Go 1.26 or newer, or `make build`). There
are no packages or plugin-index entries: the krew manifest in `deploy/krew/` is a draft that has not been submitted.
See [CHANGELOG.md](../CHANGELOG.md). Four adversarial review rounds and real-agent runs have been done; what each
found is in [tested.md](tested.md) and [history.md](history.md).

| | |
|---|---|
| **Works** | `kube-belay serve` (proxy and approval prompt in the same terminal; `--observe`), `log`, `log verify`, `policy check`, `doctor`, `--version`; `make try`. 27 consequence rules (KB101–KB154). Policy file with strict decoding. Hash-chained JSONL log, one chain per session. |
| **Tested against a real API server** | With [envtest](https://book.kubebuilder.io/reference/envtest) (kube-apiserver and etcd v1.34.1) and the real `kubectl` v1.34.1 and client-go: get/list/watch streaming, client-side and server-side apply, patch (merge, JSON, strategic), replace, create, scale, delete, `delete -l`, deletecollection, namespace and CRD delete, Secret reads and Secret tables, impersonation, token requests, the hold / approve / reject / timeout / late-approval / changed-object paths, "the rest of this command", no-op writes, observe mode, a client that gives up, and `helm install` of a two-object chart with Helm 4.3.1 (on this machine; CI skips it when Helm is missing). Details in [tested.md](tested.md). |
| **Tested on kind** | In CI ([run 46110072921](https://github.com/andronaft/kube-belay/actions/runs/46110072921) for v0.1, [run 46114868710](https://github.com/andronaft/kube-belay/actions/runs/46114868710) after the round-1 fixes; the same job runs on every pull request since, and its results are on those pull requests, not claimed here), with a real kubelet and controllers: `exec` printed the container's output, `port-forward` carried an HTTP 200, a rejected PVC delete left the data volume in place, an approved pod delete was recreated by the StatefulSet controller, the Secret value never reached the agent, the log chain verified. `logs -f` opened and printed, but new lines during the follow were not checked. |
| **Not tested** | attach; a cascade delete carried out by the real garbage collector; Helm hooks (install, upgrade and uninstall of small charts are tested on envtest); aggregated API servers (only a fake one); cloud exec-credential plugins (`aws eks get-token`, `kubelogin`); Windows; the token controller, kube-proxy and an HPA controller acting on what KB119, KB120 and the token-Secret refusal judge. A real agent (Claude Code with Claude Haiku, 13 runs) went through the round-2 code after its fixes; the round-3 changes (Helm grant, `[r]` list, Secret mark, texts) have not been run with a real agent. |
