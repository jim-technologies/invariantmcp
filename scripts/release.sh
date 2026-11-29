#!/usr/bin/env bash
# Publish one Git-only release after the Makefile runs full validation.

set -euo pipefail
shopt -s inherit_errexit

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"

refuse() {
  echo "release: refusing: $*" >&2
  exit 1
}

version="$(tr -d '[:space:]' <VERSION)"
tag="v${version}"

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
  refuse "VERSION must be MAJOR.MINOR.PATCH, got ${version}"

dirty="$(git status --porcelain --untracked-files=all)"
[[ -z "$dirty" ]] || refuse "the tree is dirty; commit or stash everything first"

git fetch --quiet origin main
git merge-base --is-ancestor HEAD origin/main ||
  refuse "HEAD is not pushed to origin/main"

heading="$(grep -m 1 '^## ' CHANGELOG.md || true)"
[[ "$heading" == "## ${tag}" || "$heading" == "## ${tag} "* ]] ||
  refuse "the first CHANGELOG.md heading must be '## ${tag}', not '${heading}'"

if git rev-parse --quiet --verify "refs/tags/${tag}" >/dev/null; then
  refuse "tag ${tag} already exists locally; bump VERSION first"
fi
remote_tag="$(git ls-remote --tags origin "refs/tags/${tag}")"
[[ -z "$remote_tag" ]] || refuse "tag ${tag} already exists on origin; bump VERSION first"

git tag -a "$tag" -m "$tag"
git push origin "refs/tags/${tag}"
echo "release: published ${tag}."
