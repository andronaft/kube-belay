#!/usr/bin/env bash
# The kind scenarios (test/e2e/scenarios, Go): what kube-belay said in each
# prompt against what the real cluster did afterwards. Runs after
# test/e2e/run.sh, on the cluster it made.
#
# Needs: docker, kind, kubectl, go. Used by `make e2e-kind` and the GitHub
# Actions "e2e on kind" job. Without a cluster, `go test ./test/e2e/scenarios`
# runs the same tests on envtest and skips the halves that need controllers.
set -euo pipefail
cd "$(dirname "$0")/../.."
CLUSTER=${CLUSTER:-belay-e2e}
WORK=${WORK:-$(mktemp -d)}
KUBECTL=${KUBECTL:-kubectl}
export XDG_STATE_HOME=$WORK/state
IMAGES="busybox:1.36.1 registry.k8s.io/metrics-server/metrics-server:v0.7.2"

kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || { echo "no kind cluster $CLUSTER: run test/e2e/run.sh first" >&2; exit 1; }
kind get kubeconfig --name "$CLUSTER" > "$WORK/scenarios-admin.kubeconfig"
admin() { "$KUBECTL" --kubeconfig "$WORK/scenarios-admin.kubeconfig" "$@"; }

echo "== pulling the test images on every node"
# Each node pulls itself: `kind load docker-image` fails on runners whose
# Docker keeps multi-platform images ("content digest … not found").
for n in $(kind get nodes --name "$CLUSTER"); do
  for i in $IMAGES; do docker exec "$n" crictl pull "$i" >/dev/null & done
done
wait

echo "== metrics-server (a real aggregated API)"
admin apply -f test/e2e/metrics-server.yaml
admin get nodes -o wide

echo "== scenarios"
set -o pipefail
BELAY_E2E_KUBECONFIG="$WORK/scenarios-admin.kubeconfig" KUBECTL="$KUBECTL" \
  go test -count=1 -v -timeout 20m ./test/e2e/scenarios/ 2>&1 | tee "$WORK/scenarios.log"

echo "== summary: what kube-belay said, what the cluster did, gaps"
grep -E -- '--- (PASS|FAIL|SKIP)|SAID:|CLUSTER:|GAP |KNOWN_BROKEN|FIXED \(' "$WORK/scenarios.log" || true
