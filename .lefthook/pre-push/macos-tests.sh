#!/usr/bin/env bash
#
# Run the tests on macOS before a push, since CI does not: GitHub is short of
# macOS runners and gives up on a job that waits too long for one.
#
# The last commit of each pushed branch or tag is tested, as CI does it, and not
# the ones before it. It is exported first, so changes that are not committed
# neither break a push nor hide a failure
#
# Called by lefthook with what git gives a pre-push hook on stdin:
#   <local ref> <local sha> <remote ref> <remote sha>
set -euo pipefail

if [[ $(uname -s) != Darwin ]]; then
	echo "pre-push: not macOS, CI runs the tests"
	exit 0
fi

# Git points hooks at this repository through the environment. The tests make
# repositories of their own, and must not reach this one.
root=$(git rev-parse --show-toplevel)
# shellcheck disable=SC2046 # a list of names, one word each
unset $(git rev-parse --local-env-vars)
cd "$root"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

tested=" "
while read -r _ sha _ _; do
	# A deleted ref has nothing to test: its sha is all zeros.
	[[ -n $sha && ! $sha =~ ^0+$ ]] || continue
	commit=$(git rev-parse --verify --quiet "$sha^{commit}") || continue
	[[ $tested != *" $commit "* ]] || continue
	tested+="$commit "

	echo "pre-push: testing ${commit:0:7} on macOS"
	mkdir "$tmp/$commit"
	git archive "$commit" | tar -x -C "$tmp/$commit"
	(cd "$tmp/$commit" && go test -race -timeout 5m ./...) || {
		echo "pre-push: the tests fail on macOS at ${commit:0:7}, nothing was pushed" >&2
		exit 1
	}
done
