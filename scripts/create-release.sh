#!/usr/bin/env bash
# Creates the GitHub Release for a vX.Y.Z tag (run by the "GitHub Release" job
# of .github/workflows/images.yml after the release images are pushed and
# signed). The OpenCTEM release feed reads the releases list, so a tag with no
# release is never announced.
#
# - idempotent: an existing release is left as it is;
# - notes: the changelog.d fragments the tag adds since the previous tag,
#   or GitHub generated notes when it adds none;
# - marked latest only when the tag is the highest vX.Y.Z of the repository;
# - never a draft or a pre-release.
#
# Needs: GH_TOKEN (contents: write), TAG, GITHUB_REPOSITORY, and a clone with
# all tags. DRY_RUN=true prints what it would do and creates nothing.
set -euo pipefail

tag="${TAG:?TAG is required}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
dry="${DRY_RUN:-false}"

if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::release tags are vX.Y.Z, got '${tag}'" >&2
  exit 1
fi
git rev-parse -q --verify "refs/tags/${tag}^{commit}" > /dev/null || { echo "::error::tag ${tag} is not in this clone" >&2; exit 1; }

if [ "$dry" != true ] && gh release view "$tag" -R "$repo" > /dev/null 2>&1; then
  echo "release ${tag} exists, nothing to do"
  exit 0
fi

# Release tags, oldest to newest.
tags="$(git tag -l 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V)"
prev="$(grep -Fx -B1 "$tag" <<<"$tags" | head -n1 || true)"
[ "$prev" = "$tag" ] && prev=""
newest="$(tail -n1 <<<"$tags")"

latest=false
[ "$newest" = "$tag" ] && latest=true

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT
# Fragments are never removed, so "added since the previous tag" is the
# fragment set of this release. The first release compares to the empty tree.
base="${prev:-$(git hash-object -t tree /dev/null)}"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  git show "${tag}:${f}" >> "$notes"
  printf '\n' >> "$notes"
done < <(git diff --name-only --diff-filter=A "$base" "$tag" -- 'changelog.d/*.md' | sort)

args=(--repo "$repo" --title "$tag" --verify-tag "--latest=${latest}")
if [ -s "$notes" ]; then
  args+=(--notes-file "$notes")
else
  args+=(--generate-notes)
  [ -n "$prev" ] && args+=(--notes-start-tag "$prev")
fi

echo "release ${tag}: previous=${prev:-none} latest=${latest} notes=$([ -s "$notes" ] && echo fragments || echo generated)"
if [ "$dry" = true ]; then
  echo "dry run: gh release create ${tag} ${args[*]}"
  if [ -s "$notes" ]; then cat "$notes"; fi
  exit 0
fi
gh release create "$tag" "${args[@]}"
