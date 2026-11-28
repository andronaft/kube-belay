#!/usr/bin/env bash
# Check a kube-belay release and rebuild its binaries bit for bit.
#
#   scripts/verify-release.sh v0.2.0       download the release, check checksums.txt, the cosign signature and the
#                                          build provenance, then rebuild every binary from the tag and compare
#   scripts/verify-release.sh --dist dist  rebuild the binaries of a local goreleaser dist/ (snapshot) from this
#                                          checkout and compare (CI uses it to prove the recipe on every PR)
#
# Needs: git, go (1.21 or later; the exact toolchain each binary names is fetched with GOTOOLCHAIN), shasum, tar;
# for a tag also gh and cosign. docs/verify.md has the same steps by hand.
set -euo pipefail

REPO=${REPO:-andronaft/kube-belay}
WORKFLOW=.github/workflows/release.yml
ISSUER=https://token.actions.githubusercontent.com
UNSIGNED_TAGS=" v0.1.0 " # built on the author's laptop, before release.yml existed

say() { printf '%s\n' "$*"; }
fail() { printf 'verify-release: FAIL: %s\n' "$*" >&2; exit 1; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }

# rebuild SRC_DIR VERSION BINARY GOOS GOARCH: build from SRC_DIR the way goreleaser does and compare with BINARY.
rebuild() {
  local src=$1 version=$2 bin=$3 goos=$4 goarch=$5 gover out
  gover=$(go version -m "$bin" | awk 'NR == 1 {print $2}')
  case $gover in go1.*) ;; *) fail "$bin: no Go build info" ;; esac
  out=$(mktemp -d)/kube-belay
  (cd "$src" && env GOFLAGS= GOTOOLCHAIN="$gover" CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOAMD64=v1 GOARM64=v8.0 \
    go build -trimpath -ldflags "-s -w -X github.com/andronaft/kube-belay/internal/cli.Version=$version" \
    -o "$out" ./cmd/kube-belay)
  if [ "$(sha "$bin")" = "$(sha "$out")" ]; then
    say "  rebuilt $goos/$goarch with $gover: identical ($(sha "$out"))"
  else
    say "  release: $(sha "$bin")"; say "  rebuilt: $(sha "$out")"
    say "  build info of each (diff them):"; say "    go version -m $bin"; say "    go version -m $out"
    fail "$goos/$goarch with $gover differs"
  fi
}

if [ "${1:-}" = "--dist" ]; then
  dist=${2:?usage: verify-release.sh --dist DIR}
  version=$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$dist/metadata.json")
  [ -n "$version" ] || fail "no version in $dist/metadata.json"
  say "rebuilding the binaries of $dist (version $version) from $(pwd)"
  n=0
  for bin in "$dist"/kube-belay_*/kube-belay; do
    platform=$(basename "$(dirname "$bin")") # kube-belay_linux_amd64_v1, kube-belay_darwin_arm64_v8.0
    goos=$(cut -d_ -f2 <<<"$platform"); goarch=$(cut -d_ -f3 <<<"$platform")
    rebuild . "$version" "$bin" "$goos" "$goarch"; n=$((n + 1))
  done
  [ "$n" -gt 0 ] || fail "no binaries in $dist"
  say "OK: $n binaries rebuilt bit for bit"
  exit 0
fi

tag=${1:?usage: verify-release.sh vX.Y.Z | --dist DIR}
case $tag in v*) ;; *) fail "a tag looks like v0.2.0" ;; esac
work=$(mktemp -d)
say "working in $work"

say "1. download the $tag assets"
gh release download "$tag" -R "$REPO" -D "$work/assets"
cd "$work/assets"

say "2. checksums"
shasum -a 256 -c checksums.txt

say "3. cosign signature of checksums.txt"
if [ -f checksums.txt.sigstore.json ]; then
  cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity "https://github.com/$REPO/$WORKFLOW@refs/tags/$tag" \
    --certificate-oidc-issuer "$ISSUER"
elif [[ $UNSIGNED_TAGS == *" $tag "* ]]; then
  say "  $tag is NOT signed: it was built on the author's laptop, before release.yml. Only steps 2 and 5 apply."
else
  fail "no checksums.txt.sigstore.json in $tag"
fi

say "4. build provenance of each archive"
if [[ $UNSIGNED_TAGS == *" $tag "* ]]; then
  say "  $tag has no provenance (laptop build)."
else
  for a in kube-belay_*.tar.gz; do
    gh attestation verify "$a" --repo "$REPO" --signer-workflow "github.com/$REPO/$WORKFLOW" \
      --source-ref "refs/tags/$tag" --deny-self-hosted-runners >/dev/null
    say "  $a: provenance OK (built by $WORKFLOW at refs/tags/$tag)"
  done
fi

say "5. rebuild from the tag"
git clone --quiet --depth 1 --branch "$tag" "https://github.com/$REPO.git" "$work/src" 2>/dev/null
for a in kube-belay_*.tar.gz; do
  base=${a%.tar.gz}                                 # kube-belay_0.2.0_linux_amd64
  version=$(cut -d_ -f2 <<<"$base"); goos=$(cut -d_ -f3 <<<"$base"); goarch=$(cut -d_ -f4 <<<"$base")
  mkdir -p "$work/x/$base" && tar -xzf "$a" -C "$work/x/$base" kube-belay
  rebuild "$work/src" "$version" "$work/x/$base/kube-belay" "$goos" "$goarch"
done
say "OK: $tag verified"
