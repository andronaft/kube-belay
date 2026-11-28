# Security

## What counts as a vulnerability

kube-belay is a seat belt, not a security boundary (see the README). An agent that uses another credential on the
same machine is a known limit, not a vulnerability. These are vulnerabilities, and we want to hear about them:

- a write that reaches the API server without the policy's decision, a person's yes, or the dry run it was approved on;
- a "dry run" that persists anything;
- any way for a process other than the `kube-belay serve` terminal to approve a request;
- the session token or the real credentials leaking (to the agent, the log, the terminal, or the network);
- the proxy accepting connections from anything but 127.0.0.1, or requests without the session token;
- text from the agent or the cluster that can fake or hide parts of the approval prompt;
- Secret values in the log or the prompt.

## How to report

Please use GitHub's private vulnerability reporting for this repository ("Security" tab → "Report a vulnerability").
Do not open a public issue for a vulnerability. Include the kube-belay version or commit, the client and its version
(kubectl, helm, client-go), and the steps to reproduce.

There is no bug bounty. This is a one-person open-source project; expect an answer within a week.

## How releases are built and signed

From v0.2.0 on, releases are built only by `.github/workflows/release.yml`, in GitHub Actions, when the maintainer
pushes a tag `v*` that points at a commit on `main`. The workflow runs the unit tests and `govulncheck` (it stops on a
vulnerability in called code), builds with a pinned Go toolchain and goreleaser, signs `checksums.txt` with cosign
keyless (GitHub OIDC: no keys or secrets exist), records build provenance for every archive, attaches an SBOM per
archive, checks its own signature, provenance and a bit-for-bit rebuild, and only then publishes the release. All
actions are pinned by commit. [docs/verify.md](docs/verify.md) has the commands to check a download.

v0.1.0 was built on the author's laptop and is not signed; it does rebuild bit for bit from its tag with go1.27.1.

## Supported versions

Only the latest release and the latest commit on `main`.
