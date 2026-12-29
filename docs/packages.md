# Homebrew and krew: what is ready, and what the maintainer does by hand

The Homebrew cask exists since v0.3.0: `brew install --cask andronaft/tap/kube-belay`. The krew plugin is in krew-index since
03.12.2026: `kubectl krew install belay`. This page is the maintainer's to-do list for the two packages, and what each one
does and does not prove about the binary it installs.

## Homebrew

**Ready in the repository.** `.goreleaser.yaml` has a `homebrew_casks` section (goreleaser v2.20.2, the version the
release workflow pins; the older `brews` section is deprecated since v2.10). On each release it writes a cask
`Casks/kube-belay.rb` with the release's archive URLs and their sha256, the same sums as `checksums.txt`, and pushes it
to `andronaft/homebrew-tap`. It pushes only when the secret `HOMEBREW_TAP_TOKEN` is set and not empty; until then the
upload is skipped (`skip_upload` is `true`) and the release goes on as before. Checked by reading goreleaser v2.20.2's
cask code: the skip is decided before the token is read, so an unset token is never read. Not checked: `goreleaser
check` and a snapshot build were not run on the machine where this was written (goreleaser is not installed there);
the `snapshot` job in `.github/workflows/release.yml` runs both on every pull request.

**What the maintainer does, once** (steps 1 to 3 done on 30.11.2026: the tap exists with a README on `main`, and the
secret is set. v0.3.0 pushed the cask, and its four sha256 lines equal those of the release's `checksums.txt`; the
`brew install` half of step 4 runs in CI since 02.12.2026: the `brew-macos` job of `.github/workflows/released.yml`
installs the cask on a GitHub macOS runner (arm64; Intel since 29.12.2026) after every release and every Monday, checks that the cask names
the release and that its four sha256 lines are in `checksums.txt`, and runs the binary. In
[run 46889730708](https://github.com/andronaft/kube-belay/actions/runs/46889730708) the installed binary carried
`com.apple.quarantine` (set by Homebrew Cask) and `kube-belay --version` and `doctor` ran from the shell. Not done: the
same on a person's Mac):

1. Create the public repository `andronaft/homebrew-tap` on GitHub, with a `main` branch (a README is enough). The
   name must start with `homebrew-` for `brew tap andronaft/tap` to find it.
2. Create a fine-grained personal access token: GitHub → Settings → Developer settings → Fine-grained tokens →
   Generate new token. Resource owner `andronaft`; Repository access "Only select repositories" →
   `andronaft/homebrew-tap` only; Repository permissions → Contents: **Read and write** (Metadata: read-only is added
   by GitHub and cannot be removed); nothing else. A token with Metadata alone makes the release fail with "403
   Resource not accessible by personal access token" while pushing the cask; the release then stays a draft. Fix the
   token's permissions (its value does not change) and re-run the failed job: `replace_existing_draft` replaces the
   draft. Expiry: the shortest you are willing to renew (90 days, say).
3. In `andronaft/kube-belay` → Settings → Secrets and variables → Actions, add a repository secret named
   `HOMEBREW_TAP_TOKEN` with that token. Nothing else needs it.
4. The next tag pushes the cask. Then, on a Mac that never had kube-belay: `brew install --cask
   andronaft/tap/kube-belay`, `kube-belay --version`, and compare the cask's `sha256` lines with `checksums.txt` of
   that release. Write the result in [tested.md](tested.md#wave-3). Until that has been done, the README does not
   print a `brew install` line.

**What a leaked token can and cannot do.** It can write any file in `andronaft/homebrew-tap`: change the cask's URL
and sha256 to someone else's binary, and every `brew install` or `brew upgrade` after that installs it. It cannot
touch `andronaft/kube-belay`, its releases, tags or secrets, other repositories, or the account's settings, and it
cannot re-sign anything: a binary it points to has no cosign signature from this repository's workflow and no build
provenance. If it leaks: revoke it in Developer settings, look at the tap's commit history, and revert anything the
release workflow did not commit.

**What the cask proves, and what it does not.** Homebrew checks the archive against the cask's sha256, so you get
the bytes the tap named. It does not check the cosign signature of `checksums.txt` or the build provenance: whoever
can write to the tap decides what the cask names. To check a Homebrew download the same way as a manual one, run
`gh attestation verify` on the archive Homebrew downloaded (`brew --cache --cask kube-belay` prints its path), as
[verify.md](verify.md) shows for a manual download. That command has not been run on a Homebrew download yet. The
binary is not notarized; the cask's caveats say so. The cask does not remove the quarantine attribute for you
(goreleaser can add a hook for that; it turns Gatekeeper's check off for this binary, so it is left to the maintainer
to decide).

One more limit: goreleaser pushes the cask during the `goreleaser release` step, while the release is still a draft
and before the workflow's own checks (cosign, provenance, rebuild). If one of those checks fails, the tap already
names archives of an unpublished draft, and `brew install` fails to download them until the draft is published or the
cask is reverted.

## krew

**Ready in the repository.** [deploy/krew/belay.yaml](../deploy/krew/belay.yaml) is the manifest for v0.3.0: four
platforms (darwin and linux, amd64 and arm64), each with the archive URL and the sha256 from the release's
`checksums.txt` (they also match the digests GitHub shows for the assets). The plugin is `kubectl belay`.

Read against [krew's developer guide](https://krew.sigs.k8s.io/docs/developer-guide/) (29.11.2026):

- **The binary name.** krew "creates a symbolic link named kubectl-foo … to your plugin executable", named from
  `metadata.name`. The archives hold `kube-belay` at their root; `bin: kube-belay` makes krew link it as
  `kubectl-belay`. Nothing is missing from the archives for that. kube-belay's own help and messages still say
  `kube-belay …`, not `kubectl belay …`; the guide's best practices suggest the `kubectl` prefix when run as a plugin.
  That is a suggestion, not a rule.
- **Files.** No `files:` list, so krew extracts everything, `LICENSE` included (the submission checklist asks for the
  licence file in the archive and extracted).
- **The name.** `belay` is lowercase, one word, does not repeat "kube", and was not in krew-index before this
  plugin (`plugins/belay.yaml` did not exist there). The guide recommends that the repository name starts with `kubectl-`;
  this one is `kube-belay`.
- **Version.** `v0.3.0`, with the `v`; a pre-release, which the caveats say.

Done on 30.11.2026 with krew v0.5.0: `kubectl krew install --manifest=deploy/krew/belay.yaml` on macOS arm64, then
`kubectl belay --version` (0.3.0) and `kubectl belay doctor`; `KREW_OS=linux KREW_ARCH=amd64` installed the Linux
amd64 binary (sha256 checked by krew) with LICENSE, NOTICE, README.md and CHANGELOG.md next to it. Submitted as
[kubernetes-sigs/krew-index#6772](https://github.com/kubernetes-sigs/krew-index/pull/6772) and merged on 03.12.2026.
`plugins/belay.yaml` in krew-index equals `deploy/krew/belay.yaml` without its header comment (compared on
04.12.2026). Not done yet: `kubectl krew update` and `kubectl krew install belay` from the index on a machine that
never had the plugin.

**What the maintainer does** (plan, section 6 item 4; steps 1 and 2 are done):

1. Install krew ([its quickstart](https://krew.sigs.k8s.io/docs/user-guide/setup/install/)) if you want to test
   locally, then on a Mac: `kubectl krew install --manifest=deploy/krew/belay.yaml`, `kubectl belay --version`,
   `kubectl belay doctor`, `kubectl krew uninstall belay`. For Linux on the same machine: `KREW_OS=linux
   KREW_ARCH=amd64 kubectl krew install --manifest=deploy/krew/belay.yaml` checks the download and the sha256 (the
   Linux binary will not run on macOS).
2. Fork `kubernetes-sigs/krew-index`, add the manifest as `plugins/belay.yaml`, and open the pull request yourself.
   Their bot validates it; a person reviews new plugins (the plan expects 2 to 7 weeks).
3. Now that it is merged, later versions can be bumped by krew's release bot
   ([automating updates](https://krew.sigs.k8s.io/docs/developer-guide/release/automating-updates/)), which needs no
   secret. That is not set up.

krew checks the archive against the manifest's sha256, the same limit as the cask: it does not check the cosign
signature or the provenance.
