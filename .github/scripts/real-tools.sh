#!/usr/bin/env bash
# Puts the trivy and betterleaks the images ship into a directory, for the
# tests that run the real tools (OPENCTEM_REAL_TOOLS).
#
#   real-tools.sh <dir>
set -euo pipefail

dir="${1:?usage: real-tools.sh <dir>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$dir"
for tool in trivy betterleaks; do
  # The digest-pinned stage the image copies the tool from.
  image="$(sed -nE "s/^FROM ([^ ]+@sha256:[0-9a-f]{64}) AS ${tool}\$/\1/p" "$root/images/$tool/Dockerfile" | head -n 1)"
  [ -n "$image" ] || { echo "real-tools: no pinned image for $tool in images/$tool/Dockerfile" >&2; exit 1; }
  docker run --rm --entrypoint sh "$image" -c "cat \"\$(command -v $tool)\"" > "$dir/$tool"
  chmod 0755 "$dir/$tool"
done
"$dir/trivy" --version | head -n 1
"$dir/betterleaks" version
