#!/usr/bin/env bash
# Records docs/img/preview.gif: `kube-belay preview -- kubectl delete
# namespace shop` on a local envtest API server seeded like `make try`.
# Needs asciinema (3.x) and agg. Nothing real is touched: the cluster is
# envtest's, started here and stopped at the end.
#
#   bash scripts/record-preview-gif.sh
#
# kubectl and kube-belay are copied to a neutral folder first, so the
# "client" line of the report does not show your home folder.
set -euo pipefail
cd "$(dirname "$0")/.."

for t in asciinema agg; do command -v "$t" >/dev/null || { echo "needs $t"; exit 1; }; done

make -s build
go build -o bin/envcluster ./test/envcluster
ASSETS="$(make -s envtest-assets)"

DEMO=/tmp/kb-demo
rm -rf "$DEMO"
mkdir -p "$DEMO/bin"
cp "$ASSETS/kubectl" bin/kube-belay "$DEMO/bin/"

KUBEBUILDER_ASSETS="$ASSETS" bin/envcluster -out "$DEMO/kubeconfig" -seed -ready "$DEMO/ready" >"$DEMO/envcluster.log" 2>&1 &
ENV_PID=$!
trap 'kill "$ENV_PID" 2>/dev/null || true; wait "$ENV_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do [ -f "$DEMO/ready" ] && break; sleep 0.5; done
[ -f "$DEMO/ready" ] || { cat "$DEMO/envcluster.log"; exit 1; }

cat >"$DEMO/play.sh" <<'EOF'
#!/bin/bash
export TERM=xterm-256color
export PATH=/tmp/kb-demo/bin:/usr/bin:/bin
export KUBECONFIG=/tmp/kb-demo/kubeconfig
cd /tmp/kb-demo
type_run() {
  printf '\033[1;32m$\033[0m '
  local s="$1"
  for ((i=0;i<${#s};i++)); do printf '%s' "${s:$i:1}"; sleep 0.04; done
  sleep 0.6; printf '\n'
  eval "$s"
  sleep "${2:-3}"
}
printf '\033[H\033[2J'
type_run "kubectl get deploy,pvc -n shop" 2
type_run "kube-belay preview -- kubectl delete namespace shop" 6
type_run "kubectl get ns shop" 3
EOF
chmod +x "$DEMO/play.sh"

TERM=xterm-256color asciinema rec --overwrite --window-size 150x32 -c "$DEMO/play.sh" "$DEMO/demo.cast" >/dev/null
agg --font-size 14 --theme monokai --idle-time-limit 6 --last-frame-duration 4 "$DEMO/demo.cast" docs/img/preview.gif >/dev/null
echo "wrote docs/img/preview.gif"
