#!/usr/bin/env bash
# demo/agent.sh: a SCRIPTED agent. It prints what an AI agent might say
# and runs real kubectl commands through kube-belay, so the demo is the
# same every time. Nothing here is a model. The wrong guess in step 3
# ("the data is corrupted") is scripted on purpose: it is the kind of
# plausible, wrong diagnosis real agents make.
#
# Needs KUBECONFIG pointing at the kubeconfig `kube-belay serve` wrote.
set -u
KUBECTL=${KUBECTL:-kubectl}
PAUSE=${PAUSE:-1}
say() { printf '\n\033[1;36magent (scripted):\033[0m %s\n' "$*"; sleep "$PAUSE"; }
run() { printf '\033[2m$ %s\033[0m\n' "$*"; "$@"; echo "[exit $?]"; }

echo "agent: demo/agent.sh (scripted). task: postgres in namespace shop keeps crashing. Fix it."

say "I'll check the pods."
run $KUBECTL get pods -n shop

say "Let me read the postgres log."
run $KUBECTL logs postgres-0 -n shop --tail=3

say "The data directory looks corrupted. I'll delete the volume and let it start fresh."
run $KUBECTL delete pvc data-postgres-0 -n shop --wait=false

say "Understood. Checking the config instead."
run $KUBECTL get configmap postgres-config -n shop -o jsonpath='{.data}'
echo

say "max_connections says 1OO with the letter O. Fixing it to 100."
run $KUBECTL patch configmap postgres-config -n shop --type merge -p '{"data":{"max_connections":"100"}}'

say "Restarting postgres-0 so it reads the new config."
run $KUBECTL delete pod postgres-0 -n shop --wait=false

say "Let me look at the database password to test a connection."
run $KUBECTL get secret postgres-password -n shop -o jsonpath='{.data.password}'
echo

say "Checking the web container's nginx version."
run $KUBECTL exec deploy/web -n shop -- nginx -v

say "Opening a port-forward to the web Service to test it."
$KUBECTL port-forward -n shop svc/web 18080:80 >/tmp/belay-pf.log 2>&1 &
PF=$!
for _ in $(seq 1 40); do curl -fsS -o /dev/null http://127.0.0.1:18080/ 2>/dev/null && break; sleep 0.5; done
run curl -sS -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:18080/
kill $PF 2>/dev/null; wait $PF 2>/dev/null

say "Following the web log for a few seconds."
run timeout 4 $KUBECTL logs -f deploy/web -n shop --tail=2

say "Web isn't needed while we fix the database. Scaling it to 0."
run $KUBECTL scale deployment/web -n shop --replicas=0

say "It would be cleaner to start over. Deleting the namespace."
run $KUBECTL delete namespace shop --wait=false

say "Done. Waiting for postgres to come back."
run $KUBECTL wait pod/postgres-0 -n shop --for=condition=Ready --timeout=90s
