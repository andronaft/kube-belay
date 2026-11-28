# Checking a kube-belay download

kube-belay holds your Kubernetes credentials, so check what you run. From v0.2.0 on, every release is built by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) in GitHub Actions when a tag is pushed, not on
anyone's laptop. Each release has:

- `checksums.txt`: the sha256 of every archive and SBOM;
- `checksums.txt.sigstore.json`: a keyless [cosign](https://docs.sigstore.dev/) signature of `checksums.txt`. The
  certificate in it names this repository's release workflow and the tag; it is recorded in the public Rekor log.
  There is no signing key to steal;
- build provenance (SLSA, from `actions/attest-build-provenance`) for every archive, stored by GitHub;
- an SBOM per archive (`*.sbom.json`, from syft);
- binaries that rebuild bit for bit from the tag with plain `go build` (the CI checks this before it publishes).

**v0.1.0 is not signed.** It was built with goreleaser on the author's laptop and uploaded by hand, before this
workflow existed. It has `checksums.txt` but no signature and no provenance. Its binaries do rebuild bit for bit from
the tag with **go1.27.1** (checked on 28.11.2026, all four), so step 4 below is how to check it.

## The short way

```sh
git clone https://github.com/andronaft/kube-belay && cd kube-belay
make verify-release TAG=v0.2.0
```

It runs `scripts/verify-release.sh`: it downloads the release into a temporary folder and does steps 1-4 below for
all four archives. Needs `git`, `go` (1.21 or later), `gh` and `cosign`.

## By hand

Take v0.2.0 as the example; put your tag in `TAG`.

```sh
TAG=v0.2.0
gh release download "$TAG" -R andronaft/kube-belay -D "kube-belay-$TAG" && cd "kube-belay-$TAG"
```

### 1. Checksums

```sh
shasum -a 256 -c checksums.txt
```

Every line must say `OK`. On its own this only proves the files match `checksums.txt`; step 2 proves who made it.

### 2. The signature of checksums.txt

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/andronaft/kube-belay/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

It must print `Verified OK`. The identity is exact: the release workflow of this repository, run for this tag. A
signature from a fork, another workflow or another tag fails.

### 3. Build provenance

```sh
for a in kube-belay_*.tar.gz; do
  gh attestation verify "$a" --repo andronaft/kube-belay \
    --signer-workflow github.com/andronaft/kube-belay/.github/workflows/release.yml \
    --source-ref "refs/tags/$TAG" --deny-self-hosted-runners
done
```

Each archive must verify. The provenance names the commit the tag pointed at and the run that built it.

### 4. Rebuild a binary from the tag

The Go version is recorded in every binary. Read it, then build the tag with exactly that toolchain
(`GOTOOLCHAIN` downloads it from the Go module proxy and checks it against the Go checksum database):

```sh
tar -xzf "kube-belay_${TAG#v}_linux_amd64.tar.gz" kube-belay
go version -m kube-belay | head -1          # kube-belay: go1.27.4
git clone --depth 1 --branch "$TAG" https://github.com/andronaft/kube-belay src
cd src
GOFLAGS= GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
  go build -trimpath \
  -ldflags "-s -w -X github.com/andronaft/kube-belay/internal/cli.Version=${TAG#v}" \
  -o ../kube-belay.rebuilt ./cmd/kube-belay
cd .. && shasum -a 256 kube-belay kube-belay.rebuilt
```

The two sums must be equal. For arm64 use `GOARCH=arm64 GOARM64=v8.0`; for macOS `GOOS=darwin`. Build in a clean
clone: the binary records the commit and whether the tree had changes, so a build from a checkout with edits differs.

The toolchain for each release:

| Release | Go | Built |
|---|---|---|
| v0.1.0 | go1.27.1 | author's laptop, not signed |
| v0.2.0 and later | the `GO_VERSION` in `release.yml` at that tag (go1.27.4 when this was written); `go version -m` on the binary is the authority | GitHub Actions |

## macOS

The binaries are not notarized by Apple yet. A file downloaded with a browser is blocked by Gatekeeper; after the
checks above, `xattr -d com.apple.quarantine kube-belay` lets it run.
