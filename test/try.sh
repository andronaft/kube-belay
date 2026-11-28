#!/usr/bin/env bash
# make try: kube-belay on a local API server, no Docker, no cluster.
# Starts envtest's kube-apiserver and etcd (downloaded once by
# setup-envtest, about 100 MB), seeds a demo namespace "shop", and runs
# `kube-belay serve` in this terminal with the built-in rules. It prints the
# commands to paste into a second terminal, which plays the agent.
set -euo pipefail
cd "$(dirname "$0")/.."

STATE="${XDG_STATE_HOME:-$HOME/.local/state}/kube-belay/try"
mkdir -p "$STATE"
chmod 700 "$STATE"
READY="$STATE/ready"
[ ! -e "$READY" ] || mv -f "$READY" "$READY.old"
rm -f "$STATE/admin.kubeconfig" # left by make try before round 2
# The admin credential never sits next to the agent's kubeconfig: it goes
# to a private temporary folder, serve opens it as file descriptor 3, and
# the file is deleted before serve starts. serve's command line shows
# /dev/fd/3, not a path. This is a demo cluster all the same: envtest's
# etcd listens on 127.0.0.1 without TLS or a password, so any process on
# this machine can read and write everything in it, and an agent running as
# your OS user can also find credentials in the processes' memory. Never
# put real data in it: see docs/try.md.
ADMIN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kube-belay-try-admin.XXXXXX")"
chmod 700 "$ADMIN_DIR"
ADMIN_KC="$ADMIN_DIR/admin.kubeconfig"

echo "make try: getting envtest's kube-apiserver, etcd and kubectl (downloaded once, about 100 MB) ..."
ASSETS="$(make -s envtest-assets)"
[ -x "$ASSETS/kube-apiserver" ] || { echo "make try: setup-envtest did not give a kube-apiserver (got: $ASSETS)"; exit 1; }

echo "make try: starting a local API server and seeding namespace shop ..."
KUBEBUILDER_ASSETS="$ASSETS" bin/envcluster -out "$ADMIN_KC" -seed -ready "$READY" >"$STATE/envcluster.log" 2>&1 &
ENV_PID=$!
cleanup() { kill "$ENV_PID" 2>/dev/null || true; wait "$ENV_PID" 2>/dev/null || true; rm -rf "$ADMIN_DIR"; }
trap cleanup EXIT
for _ in $(seq 1 120); do
  [ -f "$READY" ] && break
  kill -0 "$ENV_PID" 2>/dev/null || { cat "$STATE/envcluster.log"; echo "make try: the local API server did not start"; exit 1; }
  sleep 0.5
done
[ -f "$READY" ] || { cat "$STATE/envcluster.log"; echo "make try: the local API server did not start in 60 s"; exit 1; }

AGENT_KC="$STATE/agent.kubeconfig"
KUBECTL_VERSION="$("$ASSETS/kubectl" version --client 2>/dev/null | head -1 | sed 's/Client Version: //')"
cat <<MSG

------------------------------------------------------------------------------
 Open a second terminal (it plays the agent) and paste:

   export KUBECONFIG=$AGENT_KC
   export PATH="$ASSETS:\$PATH"   # envtest's kubectl $KUBECTL_VERSION

 Then try these, one at a time, and answer in this terminal:

   kubectl get pods -n shop
   kubectl patch svc web -n shop -p '{"spec":{"selector":{"app":"web-v2"}}}'
   kubectl scale deploy/web -n shop --replicas=0
   kubectl delete pvc data-postgres-0 -n shop --wait=false
   kubectl get secrets -n shop
   kubectl get secret db-creds -n shop -o yaml

 A DEMO CLUSTER: envtest's etcd listens on 127.0.0.1 with no password, so
 anything on this machine can read and write it. Never put real data in it.

 This is a local API server without a kubelet: pods never really run (they
 stay 0/1 and never become Ready; that is expected), so exec, logs and
 port-forward do not work here. Ctrl-C stops everything and prints a summary.

 kube-belay itself is $PWD/bin/kube-belay. To run \`kube-belay log\` or
 \`kube-belay doctor\` in a third terminal, first:

   export PATH="$PWD/bin:\$PATH"     # or: go install ./cmd/kube-belay

 then \`kube-belay log --writes\` shows this session (same log folder).
------------------------------------------------------------------------------

MSG
# Descriptor 3 is opened in a subshell only, which deletes the file and
# then becomes serve (exec): this script's own shell never holds it, and
# serve closes it once it has read it (on Linux the same user could read an
# open descriptor of a deleted file through /proc/<pid>/fd).
# The log goes to kube-belay's default folder, so a plain `kube-belay log`
# finds this session (the round-2 real-agent run looked there and saw nothing).
(
  rm -rf "$ADMIN_DIR"
  exec bin/kube-belay serve --kubeconfig /dev/fd/3 --policy builtin --kubeconfig-out "$AGENT_KC"
) 3<"$ADMIN_KC"
