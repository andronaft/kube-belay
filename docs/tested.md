# What is tested, and how

Written for v0.1 on 28.11.2026, updated after the round-2, round-3 and round-4 reviews of the same day. Every claim below names the test that backs it. "Proven" means a test ran and
passed on the stated setup; "not proven" means there is no run that shows it, whatever the code is designed to do.

## Test setups

| Setup | What it is | Where it runs | Command |
|---|---|---|---|
| Unit | Table tests for classification, policy, each rule, the audit chain, the approval queue and grants, messages, the session kubeconfig, the CLI | anywhere | `make test` |
| Fake upstream | `internal/proxy` tests: the real proxy handler in front of a small in-memory API server over TLS (dry run, merge patch, upgrades) | anywhere | `make test` |
| envtest | `test/envtest`: a real kube-apiserver and etcd **v1.34.1** from setup-envtest, kube-belay in front of it in the same process, driven by the real **kubectl v1.34.1** binary and by client-go **v0.37.0**. No kubelet, scheduler, controller-manager or garbage collector | macOS arm64 (this machine), and Linux in CI | `make e2e-envtest` (also part of `go test ./...`) |
| Pseudo-terminal unit test | `internal/approve` `TestTypeAheadNeverAnswers`: the real `approve.TTY` reading keys from a pseudo-terminal the test opens (darwin and linux), keys written into it before, during and after a prompt | anywhere with `/dev/ptmx` | `make test` |
| Real binary on a pty | The `kube-belay serve` binary on a pseudo-terminal in front of `test/envcluster`, keys typed into the prompt, kubectl as the agent | macOS arm64: first by hand on 28.11.2026 with a driver that was not kept; since round 1 `make try` itself is driven by `test/drive-try.py` (in the repository), which writes [try.md](try.md) | `python3 -I test/drive-try.py docs/try.md` |
| kind e2e | `test/e2e/run.sh` (passed in [run 46110072921](https://github.com/andronaft/kube-belay/actions/runs/46110072921)): kind, the demo namespace with a crashing postgres and a real PVC, the demo build with scripted answers, `demo/agent.sh` as the agent, then checks of the cluster and the log | GitHub Actions only: kind does not start on this Mac (Docker Desktop with a 2 GB VM and cgroup v1) | `make e2e-kind` |
| kind scenarios | `test/e2e/scenarios` (Go), run by `test/e2e/scenarios.sh` after the demo on the same kind cluster (1 control plane, 2 workers, `test/e2e/kind.yaml`; kind v0.30.0; metrics-server v0.7.2 from `test/e2e/metrics-server.yaml`). kube-belay is built as `serve` builds it (`upstream.Load` on a kubeconfig file, built-in policy); the test is the approver and checks what the prompt said, then what the cluster did. First green in [run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374). See "Kind scenarios: said vs did" | GitHub Actions; the same package runs on envtest anywhere (halves that need controllers or a kubelet are skipped) | `make e2e-kind`; `make e2e-scenarios` (envtest) |
| Reproducible release build | v0.1.0's four binaries (darwin and linux, amd64 and arm64) rebuilt from tag v0.1.0 with **go1.27.1** and plain `go build -trimpath` gave the same sha256 as the released ones (checked on 28.11.2026). From v0.2.0 the release workflow rebuilds and compares before it publishes ([verify.md](verify.md)) | macOS arm64, by hand; `make verify-release` does the same for any tag | `make verify-release TAG=v0.1.0` |

## Assumption register (design section 11)

| ID | Assumption | Result | How |
|---|---|---|---|
| T1 | kubectl's default `--request-timeout` is 0, so kubectl waits while a request is held | **Proven for kubectl 1.34.1**: held requests waited 2 s and 20 s and kubectl did not give up | envtest `TestClientSideApply`, every held flow |
| A1 | exec, attach and port-forward upgrades pass through | **exec, attach and port-forward proven on kind** ([run 46110072921](https://github.com/andronaft/kube-belay/actions/runs/46110072921) for exec and port-forward approved; [run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374) `TestKubeletStreams`: exec approved and rejected (the rejected command did not run), attach approved (the line reached the container's stdin) and rejected (it did not), port-forward rejected (no answer through the local port)). Locally: Proven: the upgrade request is classified before the upgrade, asked with the command or ports, and the approved request goes upstream on the HTTP/1.1 upgrade transport (envtest `TestExecAndPortForwardAreAsked`: the API server answered `pod p does not have a host assigned`); a 101 response and bytes in both directions are spliced (fake upstream `TestUpgradeIsAskedThenSpliced`). kubectl 1.34 tries WebSocket (GET) and falls back to SPDY (POST) on the same URL: seen in envtest, and one yes now covers that retry for 30 s. A working shell and tunnel to real containers were proven only by the kind job | |
| A2 | watch and `logs -f` stream | **watch proven**: a client-go watch through kube-belay received the event 1.8 ms after the create; `kubectl get -w` printed a new object. **`logs -f` proven on kind**: lines written during a 6-second follow arrived through kube-belay, not asked ([run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374), `TestKubeletStreams`: 7 lines, 6 written during the follow) | envtest `TestReadsAndWatchStream`; kind `TestKubeletStreams` |
| A3 | Replaying PATCH (merge, JSON, strategic, apply) and PUT/POST/DELETE with `dryRun=All` returns the object as it would be stored | **Proven for PATCH, PUT and POST**, and nothing was persisted. **For DELETE the assumption was wrong**, see "Bugs the tests found" | envtest `TestDryRunReplayAllWriteKinds`, `TestServerSideApply` |
| A4 | A client-side `kubectl apply` retry sends a byte-identical PATCH, so a late approval matches it | **Proven** for kubectl 1.34.1: the retry's body had the same sha256, passed on the one-shot grant, and only one write reached the server | envtest `TestClientSideApply` |
| A5 | kubectl sends `propagationPolicy` in the DELETE body; `delete -l` sends one DELETE per object | **Proven**: body `{"propagationPolicy":"Background"}`; `delete configmaps -l tier=cache` sent 3 single DELETEs, each held on its own | envtest `TestDeleteDeploymentBlastRadius`, `TestDeleteBySelectorIsOneRequestPerObject` |
| A6 | A dry-run deletecollection returns the list of items it would delete | **Proven**: a `ConfigMapList` with 3 items | envtest `TestDeleteCollectionDryRun` |
| A7 | client-go retries 429 with `Retry-After` by itself, so a held request must not be answered with 429 | **Proven**: one 429 became 11 requests; a 403 stayed 1 request | `internal/proxy` `TestClientGoRetries429ButNot403` |
| A8 | kubectl prints `Warning` response headers | **Proven**: `Warning: kube-belay: KB116 …` on an allowed write, and the findings above the error on a refused one | envtest `TestAllowedWriteShowsFindingsInKubectl`, `TestImmutableSelectorRefusedByDryRun` |
| A9 | Helm 4's release Secret holds the whole manifest | **Proven for Helm 4.3.1** since round 4: kube-belay decodes every record write (base64, gzip, JSON) and the record creates of `helm install`, `upgrade` and `rollback` of `helm create`'s chart listed its three objects and its test hook (KB154). Record reads, status-only rewrites and deletes pass under a release grant after the person's yes to the release's record read (genuine records only) | envtest `TestR2HelmPromptCounts`, `TestR4ForgedHelmRecordIsAsked`, `TestR3HelmGrantReadsReleaseValues`; `consequence` `TestR4HelmRecord` |
| A10 | Exec credential plugins work inside the proxy process | **Proven mechanically** (envtest and kind, [run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374)): the upstream kubeconfig's `exec:` plugin (the test binary, printing a `client.authentication.k8s.io/v1` ExecCredential with a real TokenRequest token and a 6 s `expirationTimestamp`) was run by `upstream.Load`'s client-go; the API server saw the plugin's ServiceAccount; an approved write landed; the plugin ran again after expiry (3 more calls in 20 s of reads, every read succeeded); when the plugin failed, the agent got kube-belay's fixed "could not reach the API server … Nothing has been changed" and the serve screen named the failed plugin (its own stderr goes to the serve process's stderr, as with kubectl). **Not proven**: `aws eks get-token`, `gke-gcloud-auth-plugin`, `kubelogin` themselves, and interactive plugins | `test/e2e/scenarios` `TestExecCredentialPlugin` |
| A11 | `k8s.io/apiserver`'s URL parser adds under 5 MB | Moot: kube-belay has its own parser (see the design's deviations) | — |
| A12 | Claude Code's Bash tool times out after 2 minutes | Not tested here; the 100 s default comes from that assumption. Cursor and Codex not checked | — |

## Bugs the tests found (fixed)

1. **The dry run of a delete really deleted.** kubectl and client-go send `DeleteOptions` in the DELETE body, and the
   API server then reads the options from the body and ignores the `dryRun=All` query parameter. The first envtest run
   showed objects gone after a *rejected* delete. kube-belay now puts `dryRun: ["All"]` inside the body (JSON or
   protobuf, which the typed client-go clients send) and refuses to simulate a delete body it cannot read, which then
   asks with KB152 instead of guessing. Tests: `internal/simulate` `TestDeleteDryRunNeverRelyOnQueryAlone`,
   `TestDryRunDeleteBodyJSONAndProtobuf`; envtest `TestDeleteCollectionDryRun`, `TestNamespaceDeleteWithData` (the
   namespace, PVC and objects still exist after rejection).
2. **Scale to zero was not seen**: `Scale.spec.replicas` is left out of the JSON when it is 0. Fixed; envtest
   `TestScaleToZeroRejected`.
3. **exec asked twice** because of kubectl's WebSocket-to-SPDY fallback with a different HTTP method. A yes now
   covers the identical retry for 30 seconds; envtest `TestExecAndPortForwardAreAsked`. A **no** was still asked twice
   and its note did not reach the agent (found by the round-1 first-user review); now a no covers the retry too, with
   its note: envtest `TestExecNoReachesTheAgent`, fake upstream `TestConnectNoAnswersTheRetry`.

## Round 1: the code review's findings and the tests that now cover them

The review of 28.11.2026 found 2 critical, 7 high, 7 medium and 11 low problems in v0.1, with probes. Each probe that
reproduced a problem is now a regression test asserting the fixed behaviour (`test/envtest/review_r1_test.go`, the
`TestR1…` tests, and the unit tests named below). The reviewer's probes for C1, C2, H2, H3, H5, H6, M1, M2, M3 and L1
were run against the unfixed code at the start of this round and failed there; the other tests were written together
with their fixes and were not run against the old code.

| Id | Problem | Test(s) |
|---|---|---|
| C1 | `DELETE …?dryRun=All` with a body really deleted, passed as the agent's own dry run | envtest `TestR1DeleteDryRunQueryWithBody`, `TestR1DeleteCollectionDryRunQueryWithBody`, `TestServerDeleteDryRunRule` (the API server's own rule, and that `deleteopts.ServerDryRun` predicts it); `deleteopts` `TestServerDryRun`; `classify` `TestDeleteDryRunFollowsTheServerRule`; fake upstream `TestDeleteWithDryRunQueryAndBodyIsHeld` |
| C2 | a name needing escaping made the read fail and hid KB131 | `simulate` `TestBeforeReadEscapesNamesOnce` (space, `:`, unicode, ESC, bidi, zero-width, tab, newline, `?`, `#`; `/`, `%`, `.`, `..` not read back), `TestBeforeReadFailureKeepsTheDryRunAnswer`; `consequence` `TestReadFailureStillJudgesTheAnswer`; envtest `TestR1PreReadFailureHidesCritical` |
| H1 | keys typed ahead answered the next prompt | `approve` `TestTypeAheadNeverAnswers` (pseudo-terminal) |
| H2 | escape sequences from names reached the prompt | `textsafe` `TestVisible`, `TestWriterKeepsSplitRunes`; `approve` `TestConsoleShowsControlCharactersVisibly`; `consequence` `TestFindingsShowHostileTextVisibly`; envtest `TestR1EscapeViaPatch`, `TestR1EscapeInRoleName` |
| H3 | KB102 vanished when the blast budget ran out | `blast` `TestSlowWalkKeepsTheTargetsFacts`, `TestUnreadableVolumeIsMaybe`, `TestClaimsKnown`; `consequence` `TestIncompleteBlast`; envtest `TestR1BlastBudgetHidesDataLoss` |
| H4 | an unknown consequence matched no `when` rule | `consequence` `TestUnknownConsequenceIsTheWorstCase`; `policy` `TestPossibleFindingsCountForWhen` |
| H5 | "yes to similar" covered a scale to zero | the key was removed in wave 2: `approve` `TestNoSimilarKey`; envtest `TestR1NoSimilarGrant` (before: `TestSimilarScope`, `TestR1SimilarGrantScope`) |
| H6 | the diff compared values cut at 80 characters | `consequence` `TestR1DiffHidesChangeAfter80Runes` |
| H7 | aggregated APIs' dry runs trusted, console subresources passed as reads | fake upstream `TestAggregatedAPIs`; `classify` `TestUpgradeOutsideConnectIsUnknown`. No real aggregated API server was run |
| M1 | a `.status` write re-asked after every yes | fake upstream `TestStatusChurnDoesNotAskAgain`; envtest `TestR1StatusChurnReask`, `TestChangedBetweenApprovalAndRetry` |
| M2 | two `serve` processes broke the log chain; a cut end went unnoticed | `audit` `TestTwoWritersSameDir`, `TestTailTruncation`, `TestRunningSessionIsLocked` |
| M3 | `log` printed raw ESC from a request path | envtest `TestR1LogInjection` |
| M4 | `[d]` and the exec line were cut | `approve` `TestDetailsAreNotCut` |
| M5 | KB131 missed escalations and flagged harmless roles | `consequence` `TestRBACJudgesRealPower` |
| M6 | no back-pressure; retries opened new asks | `approve` `TestReattach`; fake upstream `TestRetryJoinsTheWaitingAsk`. The limit of 4 parallel dry runs has no test of its own |
| M7 | the fake server and the envtest recorder shared C1's wrong assumption | both now follow `deleteopts.ServerDryRun`, which `TestServerDeleteDryRunRule` checks against kube-apiserver |
| L1 | `kubectl delete --dry-run=server` was held | envtest `TestR1KubectlDeleteDryRunServer` |
| L2 | an `Upgrade` header skipped body buffering | fake upstream `TestUpgradeOnAWriteIsRefused`; envtest `TestR1UpgradeHeaderPatch` |
| L3 | transport errors could name other credentials | fake upstream `TestUpstreamErrorTextIsFixed` |
| L4 | bidi and zero-width characters | `textsafe` `TestVisible` |
| L5 | the DeleteOptions rewrite dropped unknown fields | `deleteopts` `TestDryRunBodyKeepsUnknownFields` |
| L6 | the session lifetime was not enforced | `session` `TestKubeconfigModeAndExpiry` (the check itself; no 24-hour run) |
| L7 | a leftover temp file could loosen the kubeconfig mode | `session` `TestKubeconfigModeAndExpiry` |
| L8 | the log holds plain values | documented (threat model E5, design §7); no `values: false` option yet |
| L9 | blast LISTs were not paged | paging is in `blast.list`; no test with more than one page |
| L10 | detached asks looked live | shown in the box; no test of its own |
| L11 | no body read timeout | 30 s deadline on body reads; no test of its own |

## Round 2: the code review's findings and the tests that now cover them

The round-2 review (28.11.2026, against `5b49737`) found 2 critical, 6 high, 6 medium and 9 low problems, with
probes. Every probe was run against the unfixed code first; "failed on 5b49737" below means the probe showed the bug
there. The probes are kept as regression tests (`test/envtest/r2_probe_test.go`, `internal/proxy/r2_probe_test.go`,
`internal/approve/r2_probe_test.go`, `internal/consequence/r2_probe_test.go`), some rewritten to assert the fixed
behaviour.

| Id | Problem | On 5b49737 | Now | Test(s) |
|---|---|---|---|---|
| R2-C1 | Secret values in answers to writes: the agent's own dry runs, no-ops, approved writes | probe failed (`PATCH {} ?dryRun=All`, a no-op `PATCH {}`, `kubectl apply --server-side --dry-run=server -o jsonpath`) | fixed: every answer on Secrets that is not an approved read is asked for as JSON and loses its values and annotation values; unreadable answers withheld | envtest `TestR2SecretValuesThroughRawWrites`, `TestR2SecretValuesThroughKubectlSSADryRun`, `TestR2SecretValuesThroughWriteResponses`, `TestR2SecretCommandsStillWork` (kubectl create, apply, server-side apply, patch, label, delete; Helm install, upgrade, uninstall of a chart with a Secret); fake upstream `TestR2SecretValuesRemovedFromWriteAnswers` |
| R2-C2 | real changes passed as no-ops (list order, `{}`, quantity-equal strings, last-applied) | probe failed (4 of 5 cases written with nobody asked) | fixed: no-op only when the dry-run answer is the same stored object (`consequence.SameStored`); the diff no longer folds order, empties or quantities | envtest `TestR2NoopHidesRealChanges`; `consequence` `TestR2DiffIsExact`; envtest `TestNoChangePatchPasses` still passes |
| R2-H1 | `[r]` covered unseen writes of any kind, namespace and verb; no privileged-pod rule | probe failed (privileged hostPID pod in kube-system, Secret delete and SA create in another namespace) | fixed: `[r]` covers at most 20 plain creates/changes in the same namespace, 10 s idle, 2 min; KB141 shipped | envtest `TestR2RestWindowCoversUnseenWrites`, `TestRestOfOneApply`; fake upstream `TestRestOfTheCommand`; `consequence` `TestR2PrivilegedPod` |
| R2-H2 | a retry that joined a waiting ask ran a different change on the old yes | probe failed (fake upstream) | fixed: joins only with the same digest, otherwise a new ask that says why | fake upstream `TestR2RetryJoinsAskButRunsADifferentChange`; `approve` `TestReattach` |
| R2-H3 | an agent-written `./belay.yaml`: impersonation/credential allow and disabled rules not in the banner | probes failed | fixed: `./belay.yaml` needs `--policy`; every weakening printed with path and sha256; the file is re-read, changes printed and logged, never loaded | `policy` `TestR2EveryWeakeningIsListed`, `TestLetsThrough`; fake upstream `TestR2BannerHidesImpersonationAndCredentialAllow`, `TestR2DisabledRulesAreNotInTheBanner`. The file watcher has no automated test (checked by hand) |
| R2-H4 | a newline in a CRD key wrote fake lines into the box | probe failed | fixed: keys escaped in diff paths; console `Printf` makes arguments one line | envtest `TestR2NewlineInDiffPath` (its check was loosened by one false match, see the file); `consequence` `TestR2DiffIsExact`; `approve` `TestR2PrintfArgumentsStayOnOneLine` |
| R2-H5 | a `names` deny rule bypassed by deletecollection with a field selector | probe failed | fixed: names matched against every target of the dry run; unknown targets match deny/ask, never allow | envtest `TestR2DenyByNameVsFieldSelector`; `policy` `TestR2NamesOnDeleteCollection` |
| R2-H6 | the agent's own `dryRun=All` to an aggregated API passed | probe failed (fake upstream) | fixed: it is a write (KB152, typed yes) | fake upstream `TestR2AggregatedAgentDryRunPasses` |
| R2-M1 | lines about other requests above the prompt; key line named no request | probe failed | fixed: console held while a prompt is up; key line names the request | `approve` `TestR2HoldLineAbovePromptNamesAnotherRequest`; pseudo-terminal `TestTypeAheadNeverAnswers`, `TestBatchOnTheTerminal` still pass |
| R2-M2 | `make try` put the admin kubeconfig next to the agent's | seen (files) | fixed: private temp file, opened as fd 3 and deleted; envtest's `*.kubecfg` and `sa-signer.key` deleted after start; `doctor` lists the state folder, envtest temp files, serve command lines | `cli` `TestR2DoctorSeesStateFolderAndEnvtest`; `make try` run by hand on 28.11.2026 (`ps` showed `--kubeconfig /dev/fd/3`, the state folder had only the agent's kubeconfig, envtest's folder had no kubecfg or signing key, `kubectl get pods` worked) |
| R2-M3 | KB131 missed create pods, ephemeralcontainers, daemonsets, patch nodes, get pods/exec | probe failed | fixed | `consequence` `TestR2RBACGaps` |
| R2-M4 | Hangul fillers, tag characters and other invisibles passed | probe failed | fixed | `textsafe` `TestR2InvisibleCharacters` |
| R2-M5 | a batch `y` approved writes seen as one-line titles | from reading | fixed: batch `y` covers only plain writes; each item shows its changed fields and ⚠ facts | `approve` `TestBatchReview` |
| R2-M6 | the re-ask digest hashed values cut at 80 characters | from reading | fixed: whole values | `consequence` `TestR2DiffIsExact` (the full values); the digest itself has no direct test |
| R2-L1 | serve's stderr not sanitised | probe (`serve_stderr_escape.sh`) failed | fixed | run by hand with `--policy belay.yaml` (the probe as written no longer loads `./belay.yaml`); no automated test |
| R2-L2 | `watch=yes` classed as list | probe showed it | fixed: the API server's rule (anything but `0`/`false`, empty included) | `classify` `TestR2WatchLikeTheAPIServer`; envtest `TestR2SecretTableVariants` |
| R2-L3 | `generateName` showed the dry run's made-up name | from reading | fixed: shown as `prefix…`; `names: [prefix-*]` still matches | no test of its own |
| R2-L4 | the aggregated-API cache held its lock during a 5 s LIST | from reading | fixed: refreshed in the background | no test of its own |
| R2-L5 | unbounded memory for held requests and Secret tables | from reading | fixed: 64 waiting requests, 4 tables at once | no test of its own |
| R2-L6 | multi-line prompts redrawn under every line | seen | fixed: one-line key line, nothing printed under it while held except news about the request on screen | `approve` `TestR2HoldLineAbovePromptNamesAnotherRequest` |
| R2-L7 | threat model C7 and E2 out of date | — | corrected | — |
| R2-L8 | `log verify` "still running" can be faked by the same user | from reading | documented (threat model A8), not changed | — |
| R2-L9 | observe-mode suggestions shaped by the agent | from reading | the file says so; deletes, Secrets, RBAC and cluster-scoped objects are never suggested | fake upstream `TestObserveMode` |

Also in round 2, from the real-agent run: the **out-of-band detector** (fake upstream `TestR2OutOfBandChange`; not
run against envtest or a real agent), and `doctor` coverage (above). Round-1 fixes the reviewer could not break still
pass (`TestR2SecretTableVariants`, `TestR2DeleteBodyVariants`, `TestR2LowercaseMethod`, the fuzz targets `FuzzR2Render`
and `FuzzR2Parse`, run as seed-corpus tests in `go test`).

## Round 2: the agent experience (PR D) and its tests

| What | Test(s) | Real numbers / what is not checked |
|---|---|---|
| 403 bodies and warnings say "your user (the person running kube-belay beside you)", what and which request, and what to do (stop, tell your user, no other verbs, flags, tools or credentials, do not suggest turning kube-belay off) | `message` `TestR2PinnedTexts` (word for word), `TestTexts`; envtest and fake-upstream flows check the new phrases | not yet run with a real agent: the real-agent run used the old texts |
| `kube-belay agent-rules` and [agents.md](agents.md) | `cli` `TestAgentRules` (the snippet quotes the phrases the texts really use) | the snippet's effect was seen in **one run with one model** (Claude Haiku, run s6 vs s6b of the real-agent report), with an earlier version of the snippet; Cursor and Codex settings are described, not tested |
| One review per Helm command | envtest `TestR2HelmPromptCounts` (Helm 4.3.1, `helm create`'s chart: install, upgrade `--set replicaCount=2`, uninstall); fake upstream `TestR2HelmReleaseGrant` (other Secrets and other connections still asked); `approve` `TestR2HelmRelease` | **21 prompts on 5b49737** (the same test, run there: install 6, upgrade 6, uninstall 9), **10 after round 2** with `y` to every prompt (install 4, upgrade 2, uninstall 4), 9 with `[r]` where offered (on 5b49737 `[r]` gave 9 too, but by covering the Deployment and the deletes unseen). The round-2 grant had a hole (R3-C1, below); after the round-3 fix the same test still counts 10 and 9. Helm hooks not tested |
| Secret lists without values pass; single Secrets asked with honest text | fake upstream `TestSecretTable` (plain list passes without values, single Secret asked); `approve` `TestR2SecretAndDeleteTexts`; envtest `TestSecretsListIsNamesOnly` | `kubectl get secrets -o name` and `-o yaml` send the same `Accept: application/json` (checked with `kubectl -v=8` against envtest) |
| `log --log-dir` (same flag as serve, `-dir` kept), `log --summary`, the summary at serve's exit | `cli` `TestR2LogSummary` (also: a write with high and critical findings is listed with its outcome, most severe first); the summary printed by the real `serve` on Ctrl-C is in [try.md](try.md) (driven by `test/drive-try.py`, not a test that runs in CI) | |
| `make try` logs to the default folder and prints how to put `bin` on PATH | [try.md](try.md); after that run, `kube-belay log --summary` and `log --writes` with the run's `XDG_STATE_HOME` found the session | |
| the long `[r]` help once per session, a short line after; user agent shown as `kubectl/v1.34.1`; the namespace prompt's counts agree with KB101; no redraw or glued log line when a hold ends | `approve` `TestR2SecretAndDeleteTexts`, `TestR2HoldLineAbovePromptNamesAnotherRequest` | the pseudo-terminal tests cover the console; the full `make try` screen was looked at by hand |

## Round 3: the code review's findings and the tests that now cover them

The round-3 review (28.11.2026, against `d057a6e`) found 1 critical, 2 high, 4 medium and 8 low problems, with probes
(`envtest_r3_probe_test.go`, `proxy_r3_probe_test.go`, `policy_r3_probe_test.go`, `etcd_open_in_make_try.sh`). Every
probe was run against `d057a6e` first and failed there as the review said (the etcd script printed the demo password).
The Go probes are kept as regression tests (`test/envtest/r3_probe_test.go`, `internal/proxy/r3_probe_test.go`,
`internal/policy/r3_probe_test.go`), rewritten to assert the fixed behaviour; the other `TestR3…` tests were written with
their fixes and were not run against the old code.

| Id | Problem | On d057a6e | Now | Test(s) |
|---|---|---|---|---|
| R3-C1 | a yes to any write with a Helm annotation the agent wrote opened that release's records; a Secret labelled `owner=helm` came back in the record list with its values | probe failed (the record's values and db-creds' password were read) | fixed: the grant starts only from a yes to a read of the release's records; answers keep genuine records only (name, type `helm.sh/release.v1`, namespace); record writes covered only when genuine; the prompt says the records hold the chart's values, passwords included, names the records and the Secrets not passed on ; still open after round 3: record writes under the grant were not decoded, so a forged record passed (R4-C1, below) | envtest `TestR3HelmGrantReadsReleaseValues`; fake upstream `TestR2HelmReleaseGrant` (rewritten), `TestR3HelmGrantCoversGenuineRecordsOnly`; `approve` `TestR2HelmRelease` (rewritten); `TestR2HelmPromptCounts` still 10 / 9 |
| R3-H1 | `get secrets -o yaml`, edit, `replace` erased the password; the box showed `(redacted) → (redacted)` | probe failed (stored password `""`) | fixed: every emptied Secret carries `kube-belay.dev/values-removed`, a write that carries it back is refused without asking; KB135 (high) says "ERASES the value of data.password (11 bytes → empty)"; the diff shows lengths | envtest `TestR3RedactedListRoundTripEmptiesSecret`; fake upstream `TestR3RedactedSecretIsMarkedAndNotWrittenBack`; `consequence` `TestR3SecretErase` |
| R3-H2 | `[r]`'s "plain" kinds: LoadBalancer Service with externalIPs, externalIPs added, an HPA pinning to 1, a drain-blocking PDB, `aws-auth` and `coredns` in kube-system passed unseen | probes failed (all six) | fixed: `[r]`/batch cover only creates of new ConfigMaps, ServiceAccounts, Events and ClusterIP Services; nothing in kube-system, kube-public, kube-node-lease (also not `[a]`); KB117, KB119, KB120, KB121 | envtest `TestR3RestPlainKindsAreNotHarmless`, `TestR3RestCoversKubeSystemConfigMaps`; fake upstream `TestRestOfTheCommand` (rewritten); `approve` `TestBatchReview`, `TestBatchOnTheTerminal`; `consequence` `TestR3ExposurePDBAndHPA`, `TestR3ClusterConfigMaps` |
| R3-M1 | `make try`'s etcd open on 127.0.0.1 with no credential; fd 3 held by bash and serve | probe printed the demo password | **documented, not fixable within envtest** (etcd's flags are envtest's); fd 3 opened only in the subshell that becomes serve, and serve closes it after reading | `make try` run by hand on 28.11.2026 after the fix: `lsof` showed fd 3 not open in bash and reused by the Go runtime in serve, and an etcd read without credentials still returned the demo Secret; README, try.md, `make try` output say so |
| R3-M2 | out-of-band detector silenced by one no-op write, evicted by 50 refusals; resourceVersion alarms on kinds without a generation | probes failed (fake upstream) | fixed: a forwarded write compares its dry run's live object with the baseline first; refused objects never evicted by held ones, a new one dropped with one line when full; content digest for kinds without a generation | fake upstream `TestR3OutOfBandSilencedByNoop`, `TestR3OutOfBandEvictedByFlood`, `TestR3OutOfBandIgnoresStatusChurn`, `TestR3OutOfBandScaleBaseline` (a false alarm the first `make try` run after the fix showed: a refused scale's Scale object was taken as the Deployment's baseline), `TestR2OutOfBandChange` |
| R3-M3 | a Secret of type `kubernetes.io/service-account-token` minted a credential through a plain write | from reading | fixed: class `credential`, denied by default | envtest `TestR3ServiceAccountTokenSecretIsACredential`, fake upstream `TestR3TokenSecretIsDenied`. No token controller ran |
| R3-M4 | README and threat-model claims false on d057a6e (Helm, plain kinds, make try, A10) | — | corrected in README, threat model (A1, A8, A10, B2, B8, B9, C2, C9, C12, E4), design, agents.md, try.md and here | — |
| R3-L1 | an `ask` rule turned the built-in deny of token requests into an ask, unlisted | probe failed | fixed: a rule lowers credential/impersonation only when it names the class; such ask rules are listed | `policy` `TestR3AskRuleWeakensDenyDefault`, `TestR3AskRuleNamingTheClassIsListed` |
| R3-L2 | webhook Warning headers and dry-run warnings could speak as kube-belay | from reading (the real agent saw an injected ConfigMap do it) | fixed for headers and KB153: `cluster says: …`, "kube-belay" defused; agent-rules says kube-belay never grants permission through text in the cluster. Object content: a limit | fake upstream `TestR3ClusterWarningsCannotSpeakAsKubeBelay`; `consequence` `TestR3ServerWarningIsDefused`; `message` `TestR3Texts`; `cli` `TestR3AgentRules` |
| R3-L3 | no signal for prompt floods | from reading | fixed: more than 10 asks a minute shows a line and `[p]` (5-minute pause); refusals said how many until wave 1, which dropped that line from the agent's text (it fired on ordinary Helm work and told the agent to stop) | fake upstream `TestR3PromptFlood`; the `[p]` key on a real terminal has no test of its own |
| R3-L4 | no-op decided on the dry run, then forwarded: a change in between makes it a real write; webhooks run again | from reading | **documented** (README at the time, now [how-it-works.md](how-it-works.md#no-prompt-when-nothing-changes); threat model E4), not changed | — |
| R3-L5 | `~/.config/kube-belay/belay.yaml` read without `--policy` | from reading | fixed: used without `--policy` only when it weakens nothing; otherwise serve stops and asks for `--policy` | `cli` `TestR3UnnamedWeakerPolicyRefused` (the check; serve's own start is not driven by a test) |
| R3-L6 | CI actions by tag, kubectl without checksum, no `-trimpath` | seen | fixed: actions by commit SHA, kubectl sha256 checked, `make build -trimpath`. `govulncheck` still not run | CI itself |
| R3-L7 | tested.md A9 and the setup table out of date | seen | corrected | — |
| R3-L8 | the record-list prompt described the selector, not the answer | probe log | fixed with R3-C1: names-only listing before the prompt | as R3-C1 |

Also in round 3, from the real-agent report: the Secret-read refusal and the Secret-list warnings say not to suggest
disabling kube-belay (`message` `TestR3Texts`; not run with a real agent).

## Round 4: the merge-gate review's findings and the tests that now cover them

The round-4 review (28.11.2026, against `b6ffde7`) found 1 critical, 4 medium and 7 low problems, with probes
(`envtest_r4_probe_test.go`, `proxy_r4_probe_test.go`). Every probe was run against `b6ffde7` first and failed there
as the review said (all seven; the eighth, a check of the R3-H1 fix, passed). They are kept as regression tests
(`test/envtest/r4_test.go`, `internal/proxy/r4_test.go`), rewritten to assert the fixed behaviour and renamed after
it; the other `TestR4…` tests were written with their fixes and were not run against the old code.

| Id | Problem | On b6ffde7 | Now | Test(s) |
|---|---|---|---|---|
| R4-C1 | under a release grant a forged release record (manifest with `configmap/victim`, a `pre-delete` hook) was stored unasked; the person's own `helm upgrade` then deleted `victim` and `helm uninstall` ran the hook | probe failed (HTTP 201, nobody asked; victim gone; hook ran) | fixed: every record write is decoded; the grant covers only a write that keeps everything but the status (`info`, hooks' `last_run`) and whose name, revision and labels agree with it; every other record write, and an unreadable one, gets KB154 (high) listing the objects and hooks and is asked on its own, without `[r]` or `[a]`. Texts say "this client's Helm", not "Helm's own". Prompts for install, upgrade, uninstall of `helm create`'s chart: 12 (11 with `[r]`), was 10 (9); `helm rollback`: 3. With the fix the probe's forged records are asked, refused, and the person's upgrade and uninstall leave `victim` and create no hook object | envtest `TestR4ForgedHelmRecordIsAsked`, `TestR2HelmPromptCounts` (now with rollback); fake upstream `TestR2HelmReleaseGrant`, `TestR3HelmGrantCoversGenuineRecordsOnly` (rewritten); `consequence` `TestR4HelmRecord` |
| R4-M1 | a bootstrap token Secret (type `bootstrap.kubernetes.io/token` in kube-system) was an ordinary write | probe failed (asked as class `write`) | fixed: in kube-system, type `bootstrap.kubernetes.io/token` or a name `bootstrap-token-*` is class `credential`, denied by default. Reviewed: service-account and bootstrap tokens are the Secret types the cluster mints a credential from; Opaque, tls, dockerconfigjson, basic-auth and ssh-auth hold what the writer knows | envtest `TestR4BootstrapTokenSecretIsCredential` (also an Opaque `bootstrap-token-*`). No bootstrap-token authenticator ran |
| R4-M2 | an EndpointSlice labelled for Service `web` with endpoint 203.0.113.7 had "no known risk" and offered `[a]`, `[r]` | probe failed | fixed: KB119 for EndpointSlices with `kubernetes.io/service-name`, Endpoints, Gateway API Gateways and routes (high, warn only for the controller's own slice with Pod references); `[a]` never covers these kinds | envtest `TestR4EndpointSliceHijackHasFinding`; `consequence` `TestR4EndpointsAndGateways`; `approve` `TestR4RestAndSimilarExclusions`. No kube-proxy ran |
| R4-M3 | after `[r]` a new Service named `kubernetes` passed unseen | probe failed (201, nobody asked) | fixed: `[r]` and batch never cover a new Service `kubernetes` or `kube-dns`, ConfigMap `kube-root-ca.crt`, ServiceAccount `default`; a new Service `kubernetes` outside default (or `kube-dns` outside kube-system) is KB119. Not excluded: a new ClusterIP Service whose selector matches running pods (it moves no existing traffic, and checking would need a pod list per write) | envtest `TestR4RestSkipsServiceNamedKubernetes`; `consequence` `TestR4ServiceNamedKubernetes`; `approve` `TestR4RestAndSimilarExclusions`. No kubelet ran |
| R4-M4 | claims: "Helm's own" records, B2/C9's account of a forged record, "token requests are refused" next to R4-M1, CHANGELOG "out-of-band detector could be silenced: fixed" | — | corrected in README, the prompt and HELM texts, threat model (A10, B2, B3, B9, C9, C12, new C13), CHANGELOG, here | `message` `TestR2PinnedTexts`, `approve` `TestR2HelmRelease` (texts) |
| R4-L1 | out-of-band detector: a no-op write, then a quick delete around kube-belay, never reported | probe failed (fake upstream) | fixed for no-op writes: they keep the baseline. After a write that changes something the next read is still the new baseline (A10's remaining window) | fake upstream `TestR4OutOfBandNoopThenDelete` |
| R4-L2 | `kube─belay:` in a webhook warning reached the agent as `kube-belay:` | probe failed | fixed: mapped to ASCII before defusing. A webhook's refusal of a dry run still reaches the agent unmarked (documented) | fake upstream `TestR4ClusterWarningBoxDrawingDash` |
| R4-L3 | PDB `maxUnavailable: "00%"`, `minAvailable: "0100%"` had no KB117 | probe failed | fixed: the number is parsed. An integer `minAvailable` equal to the workload's replicas is still not judged | envtest `TestR4PDBSpellings`; `consequence` `TestR4Lows` |
| R4-L4 | KB120 ignored HPA metric changes (CPU 80 % → 1000 % scales down) | from reading | fixed: a metric change is KB120, old and new named | `consequence` `TestR4Lows`. No HPA controller ran |
| R4-L5 | `[p]` cannot be undone and the agent reads it as final | from reading | documented: the PAUSED line says it ends by itself, that only restarting serve ends it sooner, and that earlier grants still pass. No unpause key | — (text only) |
| R4-L6 | a `~/.config` policy file with only deny rules is used silently; a rule's `message:` reached the agent in kube-belay's voice | from reading | fixed: the message is marked as the policy file's words and defused; the banner says the file was not named with `--policy` | `message` `TestR4PolicyMessageMarked`, fake upstream `TestDeniedByRule` (rewritten); the banner line is not driven by a test |
| R4-L7 | KB135 named emptied annotations, not removed ones | probe log | fixed: "REMOVES annotation owner-note" | envtest `TestR4StrippedMarkRoundTripStillKB135`; `consequence` `TestR4Lows` |

## Wave 1 fix pack (after v0.1.0): noise bugs a simulated working hour found

| # | Problem | How it was seen | Fix | Test(s) |
|---|---|---|---|---|
| W1-1 | an approved `kubectl scale` that waited more than 2 s was reported as `changed (generation N → 0) NOT through kube-belay`, and the session summary repeated it | a scripted working hour; reproduced in envtest | a write to a subresource is not compared with the object's baseline (its dry run read the Scale, which has no generation); the read after the write sets the baseline. A change made around kube-belay before an approved scale is not seen either (threat model A10) | envtest `TestW1ApprovedScaleIsNotOutOfBand` (on a kube-belay of its own, so the object is surely watched: holds a scale 3.5 s with the detector running, approves it, no `out_of_band` event; a scale made around kube-belay afterwards is still logged) |
| W1-2 | `kubectl drain`'s evictions shown as `CREATE … a new object is created … no known risk` | the working hour | named `evict`; the box says the API server deletes the pod now, as `kubectl delete pod` would, because its PodDisruptionBudgets allow it, and which controller (if any) starts a new one; judged as a delete of that pod (KB104, KB105 and the delete blast); `[a]` and `[r]` are not offered (KB104 is high), as for a pod delete | envtest `TestW1DrainEvictionIsNamed` (real `kubectl drain`, 1 pod owned by a ReplicaSet behind a Service); `classify` `TestEvictionAction` |
| W1-3 | an eviction a PDB does not allow (the dry run answers 429) shown as KB152 "could not preview" at high, and asked | ran against envtest | a refusal of the real write: nothing is sent, nobody is asked, the agent gets a **403** naming the budget (kube-belay never answers 429: A7). `kubectl drain` stops on it instead of retrying every 5 s. A 429 without the budget's cause or message (throttling) is still KB152 | envtest `TestW1EvictionRefusedByPDB` (the API server's own 429 first, then the 403 through kube-belay, no persisted write, drain exits within seconds); `simulate` `TestEvictionPDB429IsARefusal` |
| W1-4 | the observe banner said "nothing that changes the cluster passes without you" and "a held request waits 1m40s" under "NOTHING IS PROTECTED" | the working hour | neither line in observe mode; one line says the rules only decide what the summary counts | `cli` `TestW1ObserveBannerIsTruthful` (the banner lines; serve itself needs a terminal) |
| W1-5 | a server-side apply that creates an object was labelled `PATCH … a new object is created` | the working hour (Helm 4's writes) | named `create (server-side apply)` | `classify` `TestCreatingPatchAction`; envtest `TestServerSideApply` |
| W1-6 | every read printed a `pass GET` line (drain's polling: 30 in 30 s), and a prompt scrolled away | the working hour | reads are counted: `N read(s) passed since …` before the next other line and at most every 10 s; `serve --show-reads` prints each; every read stays in the log | fake upstream `TestW1ReadsAreCountedNotPrinted`; [try.md](try.md) regenerated |
| W1-7 | after 10 asks a minute every refusal told the agent "You have asked your user N times … Stop sending requests", which a routine `helm install` reaches | the working hour | the line is no longer sent to the agent; the person's box still shows the count and `[p]` | fake upstream `TestR3PromptFlood` (rewritten) |
| W1-8 | every `test/envtest` run left a `kube-belay-envtest-*` folder with the test API server's admin kubeconfig in `$TMPDIR` | `ls $TMPDIR` | TestMain removes it after the API server stops, also when a test failed (a panic or `-timeout` still ends the process first) | counted before and after a full `go test ./...` run |

KB154 on a routine `helm upgrade` (a new revision's record is compared with nothing, so it lists every object at
high) was **not** changed in wave 1: comparing with the previous revision lowers a severity and needs a read of the
previous record. Wave 2 did it ([below](#wave-2)). A status-only rewrite of the same record already had no finding.

## Wave 2

Released in v0.3.0. Tests: unit (`internal/…`), envtest (a real kube-apiserver v1.34.1, the real
kubectl v1.34.1, Helm 4.3.1 on this machine; envtest runs no controllers), and the kind scenarios.

**Run on kind in CI** (29.11.2026, [run 46264721440](https://github.com/andronaft/kube-belay/actions/runs/46264721440),
both jobs green; on the author's machine kind does not start). The kind halves of the scenarios that were "gap" in
wave 1 are now checks of the new findings, and they passed against real controllers: the prompt for
`scale statefulset/db 3 → 2` carried KB102 and KB122, and the StatefulSet controller then deleted claim `data-db-2`
and its volume; the prompt for `delete statefulset/db` carried KB102 for the Terminating claim `data-db-1`, and the
claim and its volume were deleted once pod `db-1` stopped; the delete of a custom resource carried KB155, and the
patch removing its finalizer carried KB126, after which the object was deleted at once.

| # | What | Test(s) | Proven on |
|---|---|---|---|
| W2-1 | KB122 and KB102 on a StatefulSet scale-down with `whenScaled: Delete`: through `/scale` (`kubectl scale`), through a patch, two steps down (both claims), a scale up says nothing, `whenScaled: Retain` is a warning without KB102; needs the word yes typed | `consequence` `TestStatefulSetScaleDown`; `blast` `TestStatefulSetScale` (ordinals.start, an unreadable StatefulSet or volume: data loss not ruled out); envtest `TestW2StatefulSetScaleDown`; kind `TestStatefulSetVolumes` 5a | unit, envtest, kind |
| W2-2 | KB102 for a claim whose delete waits (`pvc-protection`) for a pod the write stops: `delete pod`, `delete statefulset` | `consequence` `TestPendingClaimOnDelete`; `blast` `TestPendingClaim` (a claim another pod still uses is not named); envtest `TestW2StorageClassAndFinalizers`; kind `TestStatefulSetVolumes` 5c | unit, envtest, kind |
| W2-3 | KB126 a removed finalizer; the last one on a Terminating claim is judged as the delete it finishes (KB102, typed yes), and the API server really deleted the claim at once after the yes | `consequence` `TestFinalizerRemoved`; envtest `TestW2StorageClassAndFinalizers`, `TestGapCustomResourceStuckFinalizer` (a custom resource) | unit, envtest |
| W2-4 | KB155 a delete of a custom resource, also deletecollection; counted as possible when the dry run fails | `consequence` `TestUnknownKindDelete`; envtest `TestGapCustomResourceStuckFinalizer` | unit, envtest |
| W2-5 | KB123 (`latest`, no tag, registries with ports, digests), KB124 (a lowered memory limit; removed limits and requests; quantities compared as numbers), KB125 (`100%`, a number that covers the replicas, DaemonSets), with the real `kubectl set image`, `set resources`, `patch` | `consequence` `TestFloatingImage`, `TestResourcesLowered`, `TestRolloutAllAtOnce`; envtest `TestW2WorkloadRules` | unit, envtest |
| W2-6 | KB128 (`kubectl autoscale`, then `kubectl scale`), KB127 (the pods a deleted budget guards, counted), KB129 (deny-all for every pod of the namespace, counted; `policyTypes` left out; a policy that allows something is quiet), KB130 | `consequence` `TestAutoscalerOverride`, `TestPDBRemoved`, `TestNetworkDenyAll`, `TestDefaultStorageClass`; `blast` `TestAutoscalersAndSelected`; envtest `TestW2WorkloadRules`, `TestW2StorageClassAndFinalizers` | unit, envtest |
| W2-7 | everyday writes have no finding: label, annotate, a ConfigMap create and edit, a scale up, a create with a fixed tag; an image bump is KB116 only | `consequence` `TestEverydayWritesStayQuiet`; envtest `TestW2WorkloadRules` | unit, envtest |
| W2-8 | KB154 against the stored previous revision: the same objects and hooks info, a dropped object warn, an added object, an added or changed hook, a newly privileged pod spec and a changed Role high; a hook whose labels alone change is the same hook. With Helm 4.3.1: an upgrade with the same objects is not asked for its record, one that adds a ConfigMap is, and names it; the round-4 forged records are still asked at high | `consequence` `TestHelmNewRevision`; envtest `TestW2HelmUpgradeThatAddsAnObject`, `TestR2HelmPromptCounts` (11 prompts, 10 with `[r]`), `TestR4ForgedHelmRecordIsAsked` | unit, envtest |
| W2-9 | `[a]` is gone: no prompt offers it, and the next write of the same kind is asked again | `approve` `TestNoSimilarKey`; envtest `TestR1NoSimilarGrant` | unit, envtest |
| W2-10 | `preview`: nothing the API server would act on leaves kube-belay. The guard refuses writes without `dryRun=All`, a DELETE whose body lacks it, odd spellings and upgrades (25 requests). With the real kubectl and Helm, a recorder under the guard fails the test on any such request, and the cluster is compared before and after: `kubectl delete namespace`, `apply -f -` of two objects, `scale`, a refused patch, `get`, `auth can-i` (its access review goes out as a dry run), a Secret read (no value in the output), `helm install`, `upgrade`, `uninstall`, `get values` | `proxy` `TestDryRunOnly`; envtest `TestW2PreviewKubectl`, `TestW2PreviewHelm`, `TestW2PreviewWireCheckSeesARealWrite` (the check sees a real write) | unit, envtest |
| W2-11 | `preview` refuses to start a command that reaches the cluster another way (`--kubeconfig`, `-s`, `--token`, `--as`, Helm's `--kube-…`, `--post-renderer`, plugins, `exec`, another program) and drops `KUBECONFIG`, `HELM_KUBE…`, `HELM_DRIVER…`, `KUBECTL_EXTERNAL_DIFF` and kuberc from the client's environment; with the real credentials in `KUBECONFIG` the namespace was not deleted | `cli` `TestPreviewCommandAllowed`, `TestPreviewCommandRefused` (32 commands), `TestPreviewEnv`; envtest `TestW2PreviewRefusesWaysAround` | unit, envtest |
| W2-12 | `--notify`: hostile text (a second line, an escape sequence, a quote, markup, bidi and zero-width characters, `$(…)`, an option, 5000 characters) reaches the notifier as one plain argument after `--`; one notification per prompt | `notify` `TestTextIsPlain`, `TestCommand`; `approve` `TestNotifyOncePerPrompt`; by hand on macOS: `osascript` ran with a text that tried `do shell script` and nothing ran (the notification itself was not looked at) | unit; macOS by hand |

**The review of the rules** (an independent reviewer with probe tests on envtest, 29.11.2026) found three things,
all fixed (`consequence` `TestWave2ReviewFixes`, `TestHelmNewRevision`): KB154's info text said Helm "gets nothing
new to run" although a rollback applies the revision's text (it now names the objects whose text differs; a Service
exposed under the same name is high); a namespace's `/finalize` had only "could not preview" (now KB126); KB128 was a
warning on a scale up inside the autoscaler's range (now info). Left as a known limit: an image or a value changed in
a forged revision with the same object names is info. It held: scale-down through replace, server-side apply and an
apply without `replicas`; `ordinals.start`; an unreadable volume; a failed dry run on a StatefulSet or a custom
resource delete (still critical or KB155); `ingress: [{}]` against `[]`; the beta default-class annotation;
`gateway.networking.k8s.io` and `snapshot.storage.k8s.io` as custom; no injection through `--notify`.

**The review of `preview`** (an independent reviewer, probes with the real kubectl and Helm on envtest, 29.11.2026)
could not make a write, an exec, a token request or any request with a side effect leave kube-belay, through the
request path or the guard, and could not point the client past it with flags or variables. It found two things, both
fixed: Helm ran a downloader plugin's program during a preview (the client now gets an empty plugin folder: envtest
`TestW2PreviewRunsNoHelmPlugin`, with a control run that shows the same Helm does run it outside a preview), and a
write refused only because an earlier write of the command had not happened (a cluster-admin RoleBinding in a
namespace the same manifest creates) looked like a harmless failure and passed `--fail-on` (now counted, said, and
exit status 3: `TestW2PreviewKubectl`). Left as they are and written down in [preview.md](preview.md): the client
fetches remote manifests and charts by itself, and a remote that does not answer holds the preview until
`--timeout`. Read from the code only, not shown on a server: the path `/api/v1/proxy/…`, removed from Kubernetes in
1.10, is classed as a read.

Not proven in wave 2: `preview` on kind or a cloud cluster; `preview` with Helm hooks, `--wait` or `kubectl drain`
(it stops the waiting client and says so; no test); `notify-send` on Linux; the new rules with a real agent.

## Wave 3

### `preview` hardening, and the hook that was not shipped (29.11.2026)

Released in v0.3.0. Tests: unit (`internal/…`) and envtest (a real kube-apiserver v1.34.1, the
real kubectl v1.34.1, Helm 4.3.1 on this machine; Helm is compared with the flag table only when it is 4.3). What
ships is the hardening of `kube-belay preview`. It came out of seven review rounds of a Claude Code hook over
preview, which is not shipped ([design.md](design.md#tried-not-shipped-a-claude-code-hook-over-preview)); the
round that found each thing is named.

| # | What | Found in | Test(s) | Proven on |
|---|---|---|---|---|
| W3-P1 | the subcommand comes first; in front of it only `-n V`, `--namespace V`, `--namespace=V` with a plain value that is not a subcommand's name; for 17 accepted forms the subcommand the real kubectl and Helm 4.3 run (their `--help` usage) is the one the checker read, and 19 other forms (the reviewers' commands with `-n x` added, `-n apply`, `-n -h`, `-A`, `--context`) are refused | round 1 (F1, critical) and its follow-up | `cli` `TestPreviewCommandRefused`, `TestPreviewCommandAllowed`; envtest `TestW3PrefixFormsRunTheCheckedSubcommand` | unit, envtest |
| W3-P2 | built-in children only (`create zzz` would run a `kubectl-create-zzz` plugin; `create token`, `apply edit-last-applied` are not run); `create -f`/`apply -f` take no other word; with an agent-writable folder of plugins first on `PATH`, the reviewers' commands (`--helm-command apply kustomize …`, `--api-prefix apply proxy …`, `helm --version install plugin install`, `helm --keyring install dependency update`) are refused, no agent program runs (marker, with a control run), no URL is fetched, nothing listens | rounds 1 (F1, F3, F7), 2 (N1) | envtest `TestW3PreviewHolesRunNothing` | envtest |
| W3-P3 | every flag known for its command, with its arity, from a table measured on kubectl 1.34 and Helm 4.3 (`scripts/gen_preview_flags.py`, which stops on a help format it cannot read); unknown flags refused; the 2599 flags measured again on the clients the tests use | rounds 1, 2 | `cli` `TestPreviewFlagTable`; envtest `TestW3PreviewFlagTableMatchesClients` | unit, envtest |
| W3-P4 | `--` is no flag's value; a bare `--` only for `run` and `create deployment\|job\|cronjob` | round 2 (N1) | `cli` `TestPreviewCommandRefused`; envtest `TestW3PreviewHolesRunNothing` | unit, envtest |
| W3-P5 | refused: `--edit`, `--cache-dir`, `--profile*`, Helm `--output-dir`, `--dependency-update`, `--enable-dns` | rounds 1 (F7), 2 (N3) | `cli` `TestPreviewCommandRefused`; envtest `TestW3PreviewHolesRunNothing` | unit, envtest |
| W3-P6 | the path agreement, seeded: 1500 accepted argument lists from the flag table, prefixes, child names, `--` and `-h`, run with `--help` on kubectl 1.34.1 and Helm 4.3.1: each runs the checked subcommand or is refused by the client, 0 mismatches (the round-3 reviewer's one-off run: 16,800 lists, 0) | round 3 | envtest `TestW3PathAgreementFuzz` | envtest |
| W3-P7 | the client's `PATH` is the system folders only; no `KUBECTL_*`, `EDITOR`, `VISUAL`; the client looked up once, its symlinks resolved, run by that path; the report names its path and version, with a WARNING for another version than the table's; the version probe has an allowlisted environment and keeps its 5 s limit when a child holds its output | rounds 1 (F3), 2, 3 (R3-3, R3-4, R3-6), 5 (R5-3) | `cli` `TestPreviewEnv`, `TestPreviewRunsTheResolvedClient`, `TestVersionProbeLimit` | unit |
| W3-P8 | the client's process group is killed when the preview stops it and when it ends: a child of the client does not outlive the preview | round 1 (R3) | `cli` `TestPreviewKillsTheClientsProcessGroup` | unit |
| W3-P9 | the client's discovery cache goes to the preview's folder (`KUBECACHEDIR`): a preview leaves nothing in a fresh home | round 3 (R3-5) | envtest `TestW3PreviewNothingInHome` | envtest |
| W3-P10 | requests kube-belay refuses to send are reported (`refusedRequests`, `--fail-on` exit 3) and a failed client reads "FAILED … does NOT know" | round 1 (F5) | envtest `TestW3ReviewRefusedRequestsAreReported`; `cli` `TestPreviewTextSaysWhatItDidNotSee` | envtest, unit |
| W3-P11 | KB151 quotes the API server's words, defused (an agent-written name that spoke as kube-belay); words of the command in refusals quoted and defused, look-alike characters escaped | rounds 1 (F6), 4 (N8), 5 (R5-5) | envtest `TestW3PreviewWritesAndServerWords`; `cli` `TestQuotedLookAlikes` | envtest, unit |
| W3-P12 | a file named `-h` is a file (`kubectl delete -f -h` previews the delete, KB101; the namespace stays) | round 1 (F2) | envtest `TestW3PreviewWritesAndServerWords` | envtest |
| W3-P13 | `--user` is the subject on `create rolebinding`, `create clusterrolebinding`, `set subject` | round 7 (B1) | `cli` `TestPreviewCommandAllowed` | unit |
| W3-H | a Claude Code hook over preview (`kube-belay hook claude-code`) was built and attacked in seven review rounds; each proved a hole; it is not shipped (code and tests at the tag `archive/w3-hook`; [design.md](design.md#tried-not-shipped-a-claude-code-hook-over-preview)) | rounds 1-7 | (on `feat/w3-hook`) | not shipped |

### Rule fixes, and quiet mode that was not shipped (29.11.2026)

| # | What | Test(s) | Proven on |
|---|---|---|---|
| W3-Q1 | quiet mode was built, attacked in seven review rounds, and not shipped ([design.md](design.md#tried-not-shipped-quiet-mode)); its code and tests are at tag `archive/w3-quiet` | there | |
| W3-Q2 | KB125 resolves a Deployment's `maxSurge` and `maxUnavailable` as the controller does (surge rounds up, unavailable down, both default 25%, both 0 makes unavailable 1) and fires when the resolved unavailable count is at least the replicas: replicas 1, `maxSurge: 0`, `maxUnavailable: 25%` fires; the default strategy with one replica does not | `consequence` `TestFenceposts` | unit |
| W3-Q3 | a write that unpauses a Deployment says, at info (KB116), that it rolls out whatever was changed while it was paused | `consequence` `TestResumeSaysWhatItReleases` | unit |
| W3-Q4 | the HorizontalPodAutoscaler list is "not read in full" when it has more than one page, and KB128 then says at info that it could not check | `blast` `TestAutoscalersMoreThanOnePage`; `consequence` `TestAutoscalersUnknown` | unit |
| W3-Q5 | a loud line (`!!!`: a policy file that changed, a change made around kube-belay) is never dropped while a prompt is open | `approve` `TestHeldConsoleKeepsLoudLines` | unit |
| W3-Q6 | `helm rollback` of `helm create`'s chart asks 2 times (the docs said 3); install, upgrade and uninstall 11 (10 with `[r]`) | envtest `TestR2HelmPromptCounts` (logs each command) | envtest |

### Homebrew, krew and the sandbox recipe (29.11.2026)

| What | Checked | Not checked |
|---|---|---|
| Homebrew cask in `.goreleaser.yaml` | Keys read against goreleaser's `homebrew_casks` documentation and the v2.20.2 source of its cask step: `skip_upload` is decided before the token is read, `isEnvSet` is false for an empty secret, the token field takes only `{{ .Env.X }}`; the file parses as YAML. The v0.3.0 release (30.11.2026) pushed `Casks/kube-belay.rb` to the tap, and its four sha256 lines equal those of the release's `checksums.txt`; `make verify-release TAG=v0.3.0` steps 2, 4 and 5 passed on this machine (checksums, provenance of each archive, a bit-for-bit rebuild with go1.27.4; step 3, cosign, was verified by the release workflow, cosign is not installed here) | `brew install` on a person's Mac (since 02.12.2026 CI does it on a GitHub macOS runner, arm64: `released.yml`, job `brew-macos`; the binary had `com.apple.quarantine` and ran from the shell, [run 46889730708](https://github.com/andronaft/kube-belay/actions/runs/46889730708)); `gh attestation verify` on an archive Homebrew downloaded |
| The released linux/amd64 archive on kind (02.12.2026) | `released.yml`, job `linux-kind`, after every release and weekly: the archive's sha256, `--version`, `doctor`, `preview` of `kubectl delete namespace shop` (KB101, KB102; `--fail-on high` exits 3), of a Service selector patch (KB113) and of `kubectl apply -f demo/shop.yaml`; the namespace, its Services, ConfigMaps and Secrets (uid and resourceVersion) and its claim (uid, phase, volume) are the same afterwards. First test of `preview` on kind | kubectl versions other than 1.34.1; Helm; the arm64 archives |
| krew manifest for v0.3.0 (first written for v0.2.0) | Each sha256 equals its line in the release's `checksums.txt` and the digest GitHub shows for the asset; read against krew's manifest rules and naming guide; `belay` is not in krew-index; `kubectl krew install --manifest` (krew v0.5.0, 30.11.2026) on macOS arm64 ran `kubectl belay --version` and `doctor`, and with `KREW_OS=linux KREW_ARCH=amd64` installed the Linux binary with its LICENSE | the cosign signature of that `checksums.txt` on this machine (cosign is not installed; the release workflow verified it); krew-index's validation bot; the archives' contents (read from `.goreleaser.yaml` and the README's `tar` line, not listed) |
| [sandbox.md](sandbox.md) | Every setting name against Claude Code's sandboxing, settings and permissions pages of 29.11.2026; `/usr/bin/sandbox-exec` exists; Claude Code 2.1.282 on this machine | **The recipe has not been run.** None of the check list's steps; whether `kubectl` works inside the sandbox (TLS, the connection to `127.0.0.1`); Linux (the documentation says the host's localhost is not reachable from its sandbox) |

The person runs the [check list](sandbox.md#the-check-list-you-run-by-hand) and writes each step's result here.

### `preview` with kubectl 1.37, and the observe summary (02.12.2026)

| What | Checked | Not checked |
|---|---|---|
| `preview` with kubectl 1.37.3 (Homebrew) and Helm 4.3.1, on a local envtest API server (v1.34.1) with `demo/shop.yaml` | `kubectl delete namespace shop` (KB101, 5 objects), `scale deploy/web --replicas=0` (KB114), a Service selector patch (KB113), `apply -f` of the demo with replicas 2 → 1 (KB114; the unchanged objects "nothing"), `helm install` of `helm create`'s chart (KB154 on the record, the three objects, the record's last update refused 404 as documented); the namespace and the replicas were the same afterwards. `-o json --fail-on high` of a PVC delete exited 3. `scripts/gen_preview_flags.py` on kubectl 1.37.3 against the 1.34 table: no command path added or gone, no flag's arity changed; new flags `--proxy-url`, `--as-user-extra` (on the forbidden list), `run --detach-keys`, `diff --show-secrets` (not in the table, refused); `run --filename` is no longer listed (hidden and deprecated: kubectl 1.37.3 prints that it is ignored and runs the pod; it still takes a value, so the table reads it right); envtest `TestW3PreviewFlagTableMatchesClients` with kubectl 1.37.3 (2599 flags, hidden ones included) passed. Envtest `TestW3PathAgreementFuzz` with kubectl 1.37.3 as the client: 1500 accepted argument lists, 0 mismatches; the whole envtest suite with kubectl 1.37.3 in place of 1.34.1 passed (208 s). So 1.37 no longer gets the version WARNING (`cli` `TestPreviewVersionWarning`; the four flags in `TestPreviewCommandRefused`) | kubectl 1.35, 1.36 and older than 1.34; Helm 3; a pipeline (the recipe in [preview.md](preview.md#before-a-deploy-in-a-pipeline) was not run in one) |
| The session summary (at `serve`'s exit, observe mode too, and `log --summary`) lists the writes with a high or critical finding | `cli` `TestR2LogSummary`, `TestLogSummarySeriousWrites` (ten listed and the rest counted, three findings or two and a count, observe mode's pass and a missing verdict in words, a credential request not listed) | the summary printed by a real `serve --observe` on Ctrl-C; a write retried after a hold has a new request number and is listed twice |

## Removed processes and guardrails

Released in v0.4.0. Three rules for writes that said "no known risk": a container or a named port removed (KB118),
a guardrail removed or weakened (KB132), a node deleted, cordoned or tainted (KB134). Narrower than the design note
on purpose: an image bump, a webhook caBundle, tightening pod-security, uncordoning and a PreferNoSchedule taint
stay quiet. Tests: unit (`internal/consequence`) and envtest (a real kube-apiserver, the real kubectl; no
controllers, no kubelet, so the cordon is a patch of a Node object and the pods a NetworkPolicy selects are created
by hand). Not run on kind, and not with a real agent.

| # | What | Test(s) | Proven on |
|---|---|---|---|
| W4-1 | KB118: `kubectl patch` removes container `sidecar` (high: it stops on the next rollout) and named port `http` (warn); `kubectl set image` to a fixed tag has no KB118. An init container, a CronJob, a Pod, a renamed port, an added container, a reorder and a port with no name are unit only | `consequence` `TestContainerRemoved`, `TestNamedPortRemoved`, `TestContainerEditsStayQuiet`; envtest `TestW4RemovedAndGuardrails` | unit, envtest |
| W4-2 | KB132: deleting NetworkPolicy `db` names the 3 pods its selector matches and says another policy might still cover them (high, not critical). `enforce` restricted → privileged is named. A webhook configuration deleted and `failurePolicy` Fail → Ignore are critical; removing one webhook is high; a caBundle change, a new webhook, tightening `enforce` and an audit label are quiet. Unit only for the webhook and the admission policy | `consequence` `TestNetworkPolicyDeleted`, `TestWebhookGuardrail`, `TestPodSecurityRelaxed`; envtest `TestW4RemovedAndGuardrails` | unit; envtest for the NetworkPolicy and the label |
| W4-3 | KB134: `kubectl cordon` (high), `taint` NoSchedule (warn), NoExecute (high, pods that do not tolerate it are evicted), PreferNoSchedule and `uncordon` quiet, `delete node` says the pods are not in the blast radius because a pod is not owned by its node | `consequence` `TestNodeChanged`; envtest `TestW4RemovedAndGuardrails` | unit, envtest |

## What a pod is handed

Released in v0.4.0. KB142 (a container can newly read a Secret) and KB143 (the pods run as a service account with
dangerous rights). Tests: unit and envtest (a real kube-apiserver v1.34.1 and kubectl). Not run on kind, with Helm
charts of real operators, on a cluster with thousands of bindings, or with a real agent.

| # | What | Test(s) | Proven on |
|---|---|---|---|
| W5-1 | KB142: a pod with `envFrom` a Secret, a key added to a Deployment by patch; the value is not in the prompt. Only new keys are named; a new sidecar that reads a Secret the workload already used, volumes, projected volumes, init containers, CronJob and ReplicationController are unit only. An image change, fewer keys and an `imagePullSecret` are quiet | `consequence` `TestPodReadsSecret`, `TestPodAccessReview`; envtest `TestW5PodAccess` | unit, envtest |
| W5-2 | KB143: a pod, and `kubectl set serviceaccount`, with an account bound to `edit` in its namespace. Quiet: an account with no binding, one with `automountServiceAccountToken: false`, `kubectl run` as `default` with the API server's own bindings, `kubectl set image`. Bindings through a user name, through groups and in another namespace, a role that is gone, a list cut after its first page, and refused reads (info, or "at least") are unit only | `consequence` `TestServiceAccountPower`; `blast` `TestAccountPower`, `TestAccountPowerPartialLists`; envtest `TestW5PodAccess` | unit, envtest |

## Protection, access and ways in that go away

Released in v0.5.0. Seven rules for writes that said "no known risk" (KB136–KB140, KB144, KB145), and a wider answer
when a dry run fails. Tests: unit and envtest (a real kube-apiserver v1.34.1 and kubectl). envtest runs no
controllers: that they then do what the finding says (delete the disk, stop the pods) was not watched. Not run with a
real agent.

| # | What | Test(s) | Proven on |
|---|---|---|---|
| W6-1 | KB136: a PersistentVolume Retain → Delete, a StatefulSet `whenDeleted: Delete`. One patch that sets `whenScaled: Delete` and lowers the replicas: KB122 says the claims are deleted (it said they stay), and the reverse. The Released volume (critical), a volume with no provisioner and the way back (quiet) are unit only | `consequence` `TestReclaimDelete`; envtest `TestW6StorageAndJobs` | unit, envtest |
| W6-2 | KB137: a deleted Ingress names its host. Gateway API objects are unit only | `consequence` `TestRouteRemoved`; envtest `TestW6Removed` | unit, envtest |
| W6-3 | KB138: a ConfigMap a pod reads with `envFrom`, the pod's service account; a raw deletecollection; an unused ConfigMap is quiet. The other kinds of reference, optional ones and finished pods are unit only | `blast` `TestPodsUsing`; `consequence` `TestInUseDeleted`; envtest `TestW6Removed` | unit, envtest |
| W6-4 | KB139: a CronJob suspended (warn); a new schedule is quiet. Jobs are unit only | `consequence` `TestSuspended`; envtest `TestW6StorageAndJobs` | unit, envtest |
| W6-5 | KB140: a `nodeSelector` label on a node without it. Affinity (narrower, wider) is unit only | `consequence` `TestDaemonSetPlacement`; `blast` `TestNodesLeaving`; envtest `TestW6StorageAndJobs` | unit, envtest |
| W6-6 | KB144: `served: false` on a CRD's old version | `consequence` `TestCRDVersionRemoved`; envtest `TestW6Removed` | unit, envtest |
| W6-7 | KB145: a deleted RoleBinding names who loses what. Lost subjects and deleted roles are unit only | `consequence` `TestAccessRemoved`; envtest `TestW6Removed` | unit, envtest |
| W6-8 | A dry run that fails on a pod template also names KB123, KB128 and KB141 as not ruled out; every rule is either listed for some write or named as left out | `consequence` `TestPossibleForNamesWhatItLeavesOut` | unit |

## Round 1: the first run (part B) and its tests

| What | Test(s) | What is checked |
|---|---|---|
| `make try` end to end | driven through a pseudo-terminal on macOS arm64 by `test/drive-try.py`, again after the round-2 changes; transcript in [try.md](try.md) | the banner, the KB113, KB114, KB102 (with the typed `yes` refused), Secret-read and `[r]` prompts, the agent's output; since 02.12.2026 also driven on Linux in CI (`ci.yml`, job `try-linux`), which checks the transcript for KB113, KB114, KB102 and a refusal |
| `--policy builtin`, the rules line, `PASSES WITHOUT ASKING` | `policy` `TestLetsThrough`; the transcript | the banner text itself has no unit test |
| create facts (images, replicas, service account, `⚠` lines) | `approve` `TestCreatePromptShowsFacts`; envtest `TestRestOfOneApply` (the create is named) | |
| `[r]` the rest of one command; a high finding asked on its own | envtest `TestRestOfOneApply` (kubectl apply of 6 objects: 2 prompts), fake upstream `TestRestOfTheCommand` | |
| several waiting writes from one client as one list | `approve` `TestBatchReview`, `TestBatchOnTheTerminal` (pseudo-terminal) | kubectl never sends two writes at once, so this was not seen with kubectl |
| Helm's records labelled; one install | envtest `TestHelmInstall` (Helm 4.3.1, 2 prompts for a 2-object chart); `approve` `TestHelmNote` | skipped where Helm is not installed |
| no-op writes pass | envtest `TestNoChangePatchPasses`, fake upstream `TestNoopWritePasses` | |
| `kubectl get secrets` as names only | envtest `TestSecretsListIsNamesOnly` (`get secrets`, `-A`), fake upstream `TestSecretTable` (annotations stripped, `includeObject=Object` and plain JSON asked, a non-table answer refused) | `--show-labels`, `-w` and `-o wide` were not tried through kube-belay |
| the client gives up: prompt closed, `abandoned` logged | envtest `TestClientTimeoutClosesThePrompt`, fake upstream `TestClientGoneClosesThePrompt`, `approve` `TestPromptClosesWhenTheAgentStopsWaiting` | |
| `serve` stops: waiting requests told why | fake upstream `TestStopAnswersWaitingRequests` | the real Ctrl-C path of `serve` only in the transcript (no request was waiting then) |
| a no to exec covers kubectl's SPDY retry, with the note | envtest `TestExecNoReachesTheAgent` | |
| `--observe` | fake upstream `TestObserveMode` (counts, the suggested policy loads), envtest `TestObserveModeWithKubectl` | the exit summary of the real `serve` was not run |
| `policy check` warnings, friendlier unknown-key errors | `policy` `TestWarningsForTyposAndImpossibleRules` | |
| `log` attribution, discovery hidden | `cli` `TestLogAttribution` | |
| `doctor` in the current folder | `cli` `TestDoctorSeesTheCurrentFolder` | |

## Paths proven with envtest and the real kubectl

| Flow | Test | What is checked |
|---|---|---|
| Reads pass, watch streams | `TestReadsAndWatchStream` | no prompt; event latency |
| Client-side apply create and update, timeout, late yes, retry | `TestClientSideApply` | strategic-merge PATCH shown as `data.max_connections: 1OO → 100`; the persisted body is the approved body; held text in kubectl |
| Server-side apply, create and change, reject | `TestServerSideApply` | `application/apply-patch+yaml`; dry run answer; object unchanged after reject |
| `kubectl scale --replicas=0`, reject with a note | `TestScaleToZeroRejected` | KB114; note printed; replicas unchanged |
| Allowed write with findings | `TestAllowedWriteShowsFindingsInKubectl` | KB116 printed by kubectl |
| Immutable selector | `TestImmutableSelectorRefusedByDryRun` | not asked, not forwarded; API server's error plus KB111 |
| Delete Deployment with ReplicaSet, pods and a Service | `TestDeleteDeploymentBlastRadius` | blast radius 5 objects, 3 pods; KB104, KB105 |
| `delete -l` | `TestDeleteBySelectorIsOneRequestPerObject` | 3 asks, 3 writes |
| deletecollection from client-go | `TestDeleteCollectionDryRun` | blast 3 items; reject leaves all 3 |
| PVC and namespace delete with a bound PV (reclaim Delete) and a pod using it; deny by rule | `TestNamespaceDeleteWithData` | KB102 names the volume and pod; KB101 counts objects; KB104; deny text |
| CRD delete | `TestCRDDelete` | KB103 counts 2 instances |
| Service selector change | `TestServiceSelectorChange` | KB113 "pods behind it: 3 → 0" |
| PATCH merge/JSON/strategic, PUT, POST dry runs | `TestDryRunReplayAllWriteKinds` | dry-run object; nothing persisted |
| Object changed between late yes and retry | `TestChangedBetweenApprovalAndRetry` | asked again |
| Secret read, `--as`, `create token`, `auth can-i` | `TestSecretsImpersonationTokens` | asked; denied; denied; passes |
| exec and port-forward | `TestExecAndPortForwardAreAsked` | asked with command or ports; exec reaches the API server |
| Log | `TestZZLogChain` | the hash chain of the whole run verifies |

envtest has no controllers, so the tests create what controllers would (a ReplicaSet owned by the Deployment, pods
owned by the ReplicaSet, a PV bound by `spec.volumeName`) by hand. The blast radius code reads those objects the same
way it would read them on a real cluster, but a real garbage collector, PV controller and endpoint controller were not
involved.

## Proven only with the fake upstream

401 without the token and the real credential upstream (the session token never reaches the API server); 413 for
bodies over 3 MiB; Warning header format; a client that disconnects while held; re-ask when what the write does
changes while the person reads the prompt, and no re-ask when only the resourceVersion moved; an upgrade's byte
splice; a write with an `Upgrade` header refused; aggregated APIs (writes not dry-run, console reads asked); the fixed
text for transport errors; a retry joining the waiting ask.

## The real binary on a terminal

On 28.11.2026 the `kube-belay serve` binary ran on a pseudo-terminal in front of `test/envcluster`, with kubectl
1.34.1 as the agent: `y` approved a patch (kubectl printed `Warning: kube-belay: approved by a person at …`), `m`
and a note rejected a delete (kubectl printed the note), an unanswered label patch got the held 403 after `--wait 8s`,
the late `y` let the identical retry through, and Ctrl-C printed the last log hash. This was a manual check; its
driver script is not part of the repository. On the same day, after round 1, `make try` itself was driven through a
pseudo-terminal by `test/drive-try.py` (in the repository): see [try.md](try.md).

## Not proven anywhere yet

- Helm hooks of kind Job or Pod running through kube-belay (only the `helm create` chart's test hook was listed, and
  the review's ConfigMap hook ran outside kube-belay); `helm rollback` and `helm test` with a forged record (the
  record create is asked the same way; what Helm then does is from its documentation). That a release's objects
  written one by one match the list in its record create's box is not checked.
- A real cluster's components acting on what rounds 3 and 4 judge, still not run: a kubelet setting service env
  vars from a Service named `kubernetes` (R4-M3); kube-proxy merging a hand-written EndpointSlice (R4-M2);
  externalIPs (KB119). (Proven on kind since [run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374): the token controller filling a token Secret and that token
  signing in, a bootstrap token signing in as `system:bootstrap:<id>`, the HPA controller scaling down after KB120,
  a PDB stopping a drain after KB117; see "Kind scenarios: said vs did".)
- A real AI agent on the round-3 or round-4 code (the last real-agent runs were on the round-2 code); the round-3 and
  round-4 texts, agent rules, Secret mark and `[p]` with a real agent; `[p]` on a real terminal.
- Linux `/proc/<pid>/fd` for the closed descriptor (reasoned; this Mac has no procfs; CI does not run `make try`).
- `govulncheck` (not installed here).
- Real cloud exec credential plugins (`aws eks get-token`, `gke-gcloud-auth-plugin`, `kubelogin`) on a managed
  cluster; a simulated plugin is proven (A10).
- Helm hooks on kind; a namespace delete with a finalizer-carrying CR and a PVC really hanging Terminating; a
  validating webhook with `sideEffects: Some` (dry run refused, KB152) on a real cluster.
- A real AI agent's reaction beyond the round-3 real-agent report (13 Claude Haiku runs on `d057a6e`, the round-2 code
  after its fixes): one model, each scenario once.
- kubectl versions other than 1.34.1; API servers other than 1.34.1 (and the kind node image in CI).
- Linux desktop and Windows terminals for the prompt (only macOS by hand; Windows is out of scope for v0.1).

## Release prep (not a release)

On 28.11.2026, with goreleaser v2.20.0 installed into a temporary folder for the check only: `goreleaser check`
validated `.goreleaser.yaml`, and `make snapshot` built the four archives (darwin and linux, amd64 and arm64) and
`checksums.txt` in `dist/`; the darwin/arm64 binary printed `kube-belay 0.0.1-snapshot+3ae06ac`. Nothing was
uploaded: `release` is disabled in the file. The krew manifest in `deploy/krew/` is a draft with placeholder sha256
values and has not been validated by krew or submitted. CI does not run goreleaser.

## CI

`.github/workflows/ci.yml` has two jobs: `unit + envtest` (vet, gofmt, build, `go test -race ./...` with envtest
binaries) and `e2e on kind` (`test/e2e/run.sh`). Their results for the v0.1 pull request are reported in that pull
request; this file does not claim a green run that was not seen.

The first kind run (28.11.2026, run 46109556637) failed its checks because `serve` picked up the example
`./belay.yaml`, which lets writes through on `kind-*`; the demo now passes `--policy demo/policy.yaml`. That run still
showed on a real cluster: `exec deploy/web -- nginx -v` through kube-belay printed `nginx version: nginx/1.27.5`; a
`port-forward` through kube-belay answered `HTTP 200`; KB102 named the real local-path volume (reclaim policy
Delete) and the PVC survived; postgres became Ready after the config fix.

**The second kind run passed** (28.11.2026, [run 46110072921](https://github.com/andronaft/kube-belay/actions/runs/46110072921),
both jobs green: `unit + envtest` with envtest really running, `ok test/envtest 21.9s`, and `e2e on kind`). On kind with
a real kubelet, controllers and the local-path provisioner, through kube-belay with kubectl 1.34.1, it proved:

- `exec deploy/web -- nginx -v`: asked, approved, printed `nginx version: nginx/1.27.5` (A1 for exec, WebSocket path).
- `port-forward svc/web 18080:80`: asked, approved, `curl` through the tunnel got `HTTP 200` (A1 for port-forward).
- `logs -f`: opened through kube-belay and printed the last lines. No new line arrived during the 4-second follow, so
  **live streaming of new log lines is still not proven** (A2 for `logs -f`: in part).
- Deleting the PVC `data-postgres-0` on a real dynamically provisioned volume: KB102 named the volume and its reclaim
  policy Delete, the scripted person rejected it, and the PVC was still there afterwards.
- The approved `delete pod postgres-0`: the real StatefulSet controller recreated the pod, and with the fixed config
  it became Ready (`condition met`).
- The Secret read was asked and rejected; its value (plain or base64) never reached the agent.
- `scale --replicas=0` (KB114) and `delete namespace shop` (KB101, KB102, KB104, KB106) were asked and rejected; the
  replicas and the namespace stayed.
- `kube-belay log verify`: 41 lines, chain intact; 27 requests logged.

Since [run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374) the same job also runs the kind scenarios (below): a cascade delete by the real garbage
collector, attach, `logs -f` with new lines and a simulated exec credential plugin are proven there. Still not
proven on kind: Helm; real cloud credential plugins.

The `e2e on kind` job took 1 min 33 s before the scenarios (run 46157801630) and 4 min 0 s with them
([run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374): a 3-node cluster, the demo, then 10 scenario tests in 120 s).

## Kind scenarios: said vs did

`test/e2e/scenarios`, first green on kind in [run 46189858374](https://github.com/andronaft/kube-belay/actions/runs/46189858374) (kubectl 1.34.1, kind v0.30.0's default node image). Each
line: what kube-belay said in the prompt, then what the cluster did. "Gap" lines are tests that assert today's
behaviour and fail when it changes (`GAP <id>` in the log); "known broken" lines waited for the wave-1 fix pack and are
enforced once their id is in `BELAY_E2E_FIXED` in the job (`KNOWN_BROKEN (<id>)` in the log until then, `FIXED (<id>)`
after). Both of them, `eviction-wording` and `eviction-pdb-429`, are enforced since [run 46192651944](https://github.com/andronaft/kube-belay/actions/runs/46192651944).

| Scenario (test) | kube-belay said | The cluster did | Result |
|---|---|---|---|
| GC cascade (`TestGCCascadeMatchesBlastRadius`) | `delete deployment/web`: 5 objects (the ReplicaSet and its 3 pods by name), KB104 stops 3 pods, KB105 Service web loses all 3 pods | the garbage collector removed exactly those 4 objects (by UID) in 6 s; Service and ConfigMap stayed; the Service had 0 endpoints | agree |
| Drain with PDBs (`TestDrainWithPDB`) | the agent's PDB `maxUnavailable: 0`: KB117 "node drains … stop at its pods". `kubectl drain` of a worker: the cordon (no findings) and one eviction prompt per attempt, named by pod | the allowed pod was really evicted; the guarded pod stayed on its node; drain failed with "would violate the pod's disruption budget" | agree. **Proven since the fix pack** ([run 46192651944](https://github.com/andronaft/kube-belay/actions/runs/46192651944), both checks enforced): `eviction-wording`, the eviction is shown as an eviction of that pod; `eviction-pdb-429`, the guarded pod's eviction was never asked and never forwarded, the agent got kube-belay's 403 naming the budget, and drain stopped after 5 s (2 prompts in the drain: the cordon and the allowed eviction). Before the fix (run 46189858374): "CREATE … a new object is created … no known risk", and each blocked eviction showed KB152 "could not preview", was approved, forwarded and refused upstream with 429: 5 prompts in 25 s for one pod (7 in the drain) |
| Service to 0 pods (`TestServiceSelectorToNoPods`) | KB113 "pods behind it: 3 → 0, so traffic to it stops"; a label on the controller's own EndpointSlice: KB119 at warn (the mild case), naming the 3 pod addresses | EndpointSlices and Endpoints emptied; `wget http://web/` from a pod went from "ok" to "connection refused"; the pods kept running | agree |
| Exec credential plugin (`TestExecCredentialPlugin`) | the write was held and dry-run with the plugin's token | see A10 | agree |
| StatefulSet volumes (`TestStatefulSetVolumes`, local-path, reclaim Delete) | *(this row is the wave-1 run; since wave 2 the test asserts KB122 and KB102 for the scale and KB102 for the pending claim, green on kind in [run 46264721440](https://github.com/andronaft/kube-belay/actions/runs/46264721440): [wave 2](#wave-2))* scale 3 → 2 with `whenScaled: Delete`: **no finding** ("no known risk"). `delete pvc data-db-1`: KB102 "is destroyed … used by pod db-1". `delete statefulset db` (`whenDeleted: Retain`): KB104 stops 2 pods, no claim listed | the scale deleted claim data-db-2 and its volume; data-db-1 stayed Terminating (`pvc-protection`) with its volume while db-1 ran, and was deleted with its volume only when the StatefulSet delete stopped db-1; data-db-0 and its volume stayed | **gap** `sts-scale-whenScaled`: data loss on scale-down not said. **Gap** `sts-delete-pending-claim`: the StatefulSet delete is what destroys data-db-1, and its prompt does not name it. KB102's "is destroyed" is true, but not until the pod stops; whenDeleted Retain was read right |
| HPA (`TestHPAMaxLoweredScalesDown`) | create: KB120 "sets the replicas … between 1 and 3, and scales it down if it runs more"; patch maxReplicas 3 → 1: KB120 "between 1 and 1, before 1 and 3" | the HPA controller scaled the Deployment 3 → 1 in 15 s with no request of the agent touching it (no metrics needed: it clamps to maxReplicas) | agree |
| CR with a finalizer (`TestGapCustomResourceStuckFinalizer`, also on envtest) | *(the wave-1 run; since wave 2 the delete also has KB155 (high) and removing the finalizer KB126 (high), green on envtest: [wave 2](#wave-2))* delete: KB108 (info) "stays Terminating until they finish". Removing the finalizer: "no known risk" | the CR stayed Terminating; with the finalizer removed it was deleted at once | **gap** `unknown-cr-delete` (no "does not know what this kind does when deleted"); **gap** `finalizer-removal` |
| Aggregated API (`TestAggregatedAPIMetricsServer`) | `kubectl top nodes` passed, not asked. The agent's own `dryRun=All` POST to `metrics.k8s.io`: asked as a write, KB152 "served by an aggregated API (kube-system/metrics-server) … sent none" | while held, kube-belay sent nothing but GETs to metrics.k8s.io; rejected: 0 POSTs upstream; approved: exactly the agent's own POST, answered 405 by metrics-server | agree (H7/R2-H6 proven on a real aggregated server) |
| Token Secrets (`TestTokenSecretsMintCredentials`) | the agent's `kubernetes.io/service-account-token` Secret and a bootstrap token Secret in kube-system: refused without a prompt ("never lets an agent create tokens") | the same Secrets made outside kube-belay: the token controller filled the first, and it signed in as the ServiceAccount; the bootstrap token signed in as `system:bootstrap:<id>` in `system:bootstrappers` | agree: the refusal blocks real credentials |
| Kubelet streams (`TestKubeletStreams`) | exec and attach held with the command / container; port-forward held | see A1, A2 | agree |
