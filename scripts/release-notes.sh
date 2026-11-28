#!/usr/bin/env bash
# Print the CHANGELOG.md section of a tag: from "## vX.Y.Z" up to the next
# "## " heading, without the heading itself. Fails when the section is missing
# or empty, so a tag without release notes does not publish.
#   scripts/release-notes.sh v0.2.0 > notes.md
set -euo pipefail
tag=${1:?usage: release-notes.sh vX.Y.Z [CHANGELOG.md]}
file=${2:-CHANGELOG.md}
notes=$(awk -v tag="$tag" '
  /^## / { if (found) exit; if ($2 == tag) { found = 1; next } }
  found { print }
' "$file")
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
  echo "release-notes.sh: no \"## $tag\" section in $file (or it is empty)" >&2
  exit 1
fi
printf '%s\n' "$notes"
