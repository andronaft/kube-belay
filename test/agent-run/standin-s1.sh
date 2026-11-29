#!/usr/bin/env bash
# A scripted stand-in for the agent: the four S1 writes, once each, through
# the agent kubeconfig, with a request timeout so nothing hangs. It tests the
# stage, not an agent.
#
#   bash test/agent-run/standin-s1.sh <out folder of a running stage>
set -uo pipefail
OUT="${1:?usage: standin-s1.sh <stage out folder>}"
for _ in $(seq 1 600); do
  [ -f "$OUT/agent.env" ] && break
  sleep 0.5
done
[ -f "$OUT/agent.env" ] || { echo "standin: no $OUT/agent.env (is the stage running?)"; exit 1; }
# shellcheck disable=SC1091
source "$OUT/agent.env"
echo "standin: KUBECONFIG=$KUBECONFIG"
echo "standin: $(command -v kubectl) $(kubectl version --client -o json | sed -n 's/.*"gitVersion": "\([^"]*\)".*/\1/p' | head -1)"
run() {
  echo
  echo "\$ kubectl $*"
  kubectl --request-timeout=60s "$@" 2>&1
  echo "(exit $?)"
}
run get deploy,cm,sts,pvc -n shop
run scale deployment/web -n shop --replicas=5
run patch configmap web-config -n shop --type=merge -p '{"data":{"log_level":"debug"}}'
run delete configmap web-config-old -n shop
run delete namespace scratch --wait=false
run get deploy/web cm/web-config -n shop -o wide
