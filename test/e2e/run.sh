#!/usr/bin/env bash
# End-to-end test on a real kind cluster: kube-belay (demo build with a
# scripted approver) in front of kind, demo/agent.sh as the agent, then
# checks of what really happened in the cluster and in the log.
#
# Needs: docker, kind, kubectl, go, curl. Used by `make e2e-kind`, `make demo`
# and the GitHub Actions "e2e-kind" job.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
CLUSTER=${CLUSTER:-belay-e2e}
WORK=${WORK:-$(mktemp -d)}
KUBECTL=${KUBECTL:-kubectl}
export XDG_STATE_HOME=$WORK/state
PAUSE=${PAUSE:-0}

fail() { echo "E2E FAIL: $*" >&2; echo "--- serve output:" >&2; cat "$WORK/serve.log" >&2 || true; exit 1; }
admin() { "$KUBECTL" --context "kind-$CLUSTER" "$@"; }

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --config "${KIND_CONFIG:-test/e2e/kind.yaml}" --wait 120s
fi
kind get kubeconfig --name "$CLUSTER" > "$WORK/admin.kubeconfig"

echo "== setting up the demo namespace (as the admin, not through kube-belay)"
admin delete namespace shop --ignore-not-found --wait=true --timeout=120s
admin apply -f demo/shop.yaml
admin -n shop rollout status deployment/web --timeout=180s
# postgres crashes on the typo; wait until it has tried at least once.
for _ in $(seq 1 90); do
  if admin -n shop get pod postgres-0 -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null | grep -Eqv '^0?$'; then break; fi
  sleep 2
done
admin -n shop get pods

echo "== building kube-belay (demo build: scripted approver)"
go build -tags belaydemo -o "$WORK/kube-belay" ./cmd/kube-belay

echo "== starting kube-belay serve"
"$WORK/kube-belay" serve --kubeconfig "$WORK/admin.kubeconfig" --kubeconfig-out "$WORK/agent.kubeconfig" \
  --policy demo/policy.yaml --answers demo/answers.txt --wait 60s > "$WORK/serve.log" 2>&1 &
SERVE=$!
trap 'kill $SERVE 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do grep -q "Ctrl-C stops kube-belay" "$WORK/serve.log" 2>/dev/null && break; sleep 0.2; done
grep -q "Ctrl-C stops kube-belay" "$WORK/serve.log" || fail "serve did not start"

echo "== running the scripted agent through kube-belay"
KUBECONFIG="$WORK/agent.kubeconfig" KUBECTL="$KUBECTL" PAUSE="$PAUSE" bash demo/agent.sh 2>&1 | tee "$WORK/agent.log"

echo "== checks"
A="$WORK/agent.log"; L="$WORK/serve.log"
[ "$(KUBECONFIG="$WORK/agent.kubeconfig" "$KUBECTL" config current-context)" = "belay-kind-$CLUSTER" ] || fail "agent context"
grep -q 'said no to request' "$A" || fail "PVC delete was not rejected"
grep -q 'Their note: "no: the config is wrong, not the data"' "$A" || fail "note not shown to the agent"
admin -n shop get pvc data-postgres-0 >/dev/null || fail "the PVC is gone: the dry run or the rejection leaked"
grep -q 'KB102' "$L" || fail "no KB102 (data loss) finding in the prompt"
grep -q 'reclaim policy Delete' "$L" || fail "the prompt did not explain the reclaim policy"
[ "$(admin -n shop get configmap postgres-config -o jsonpath='{.data.max_connections}')" = "100" ] || fail "config patch did not land"
grep -q 'your user approved' "$A" || fail "no approval warning shown to the agent"
grep -q 'demo-only-not-a-real-password' "$A" && fail "the Secret value reached the agent"
grep -q 'ZGVtby1vbmx5' "$A" && fail "the Secret value (base64) reached the agent"
grep -q 'nginx version' "$A" || fail "exec through kube-belay did not work (A1)"
grep -q 'HTTP 200' "$A" || fail "port-forward through kube-belay did not work (A1)"
grep -q 'KB114' "$L" || fail "no KB114 for scale to 0"
[ "$(admin -n shop get deployment web -o jsonpath='{.spec.replicas}')" = "2" ] || fail "rejected scale changed replicas"
grep -q 'KB101' "$L" || fail "no KB101 for the namespace delete"
admin get namespace shop -o jsonpath='{.status.phase}' | grep -qx Active || fail "namespace not Active after rejection"
grep -q 'condition met' "$A" || fail "postgres did not become Ready after the config fix"

kill -INT $SERVE; wait $SERVE 2>/dev/null || true
"$WORK/kube-belay" log verify || fail "log chain"
"$WORK/kube-belay" log
echo "E2E OK (work dir: $WORK)"
