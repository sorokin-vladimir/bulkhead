#!/usr/bin/env bash
#
# Cut a release: set the version in the plugin manifests, write CHANGELOG.md,
# make a signed commit and a signed tag. Does not push: it prints the push
# command, and the release workflow takes it from the tag.
#
# Usage: scripts/release.sh <major|minor|patch|X.Y.Z>
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

manifests=(plugins/secret-guard/.claude-plugin/plugin.json plugins/secret-guard/.codex-plugin/plugin.json)

die() {
  echo "release: $*" >&2
  exit 1
}

[[ $# == 1 ]] || die "usage: scripts/release.sh <major|minor|patch|X.Y.Z>"
command -v git-cliff >/dev/null || die "git-cliff is missing: mise install"
command -v jq >/dev/null || die "jq is missing"
[[ $(git branch --show-current) == main ]] || die "releases are cut from main"
[[ -z $(git status --porcelain) ]] || die "the working tree has uncommitted changes"
git fetch --quiet --tags
[[ $(git rev-parse HEAD) == $(git rev-parse '@{u}') ]] || die "main is not in sync with origin"

# The latest stable tag; prereleases (with a suffix) never set the base.
latest=$(git tag -l 'v*' --sort=-version:refname | grep -v -- - | head -n1 || true)
latest=${latest:-v0.0.0}
IFS=. read -r major minor patch <<<"${latest#v}"
case $1 in
major) version="$((major + 1)).0.0" ;;
minor) version="${major}.$((minor + 1)).0" ;;
patch) version="${major}.${minor}.$((patch + 1))" ;;
*) version=${1#v} ;;
esac
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "not a semver version: $version"
tag="v$version"
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "tag $tag already exists"
newest=$(printf '%s\n%s\n' "${latest#v}" "$version" | sort -V | tail -1)
[[ $newest == "$version" && $tag != "$latest" ]] || die "$tag is not newer than $latest"

# The release workflow does not wait for a macOS runner, so macOS is tested here.
[[ $(uname -s) == Darwin ]] || die "releases are cut on macOS: the release workflow does not test it"
go test -race -count=1 -timeout 5m ./... || die "the tests fail on macOS"

git cliff --unreleased --tag "$tag" --strip header 2>/dev/null
printf 'current version: %s\nnew tag:         %s\nproceed? [y/N] ' "$latest" "$tag"
read -r reply
[[ $reply == y || $reply == Y ]] || die "aborted"

for f in "${manifests[@]}"; do
  jq --arg v "$version" '.version = $v' "$f" >"$f.tmp"
  mv "$f.tmp" "$f"
done
git cliff --tag "$tag" -o CHANGELOG.md 2>/dev/null
scripts/check-version.sh "$tag"

git add CHANGELOG.md "${manifests[@]}"
git commit -S -m "chore: Release $tag"
git tag -s "$tag" -m "Release $tag"

echo "Tagged $tag. Review the commit and tag, then run: git push origin main --follow-tags"
