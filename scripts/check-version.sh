#!/usr/bin/env bash
#
# Check that the plugin manifests carry the version of a release tag. Claude
# Code offers a plugin update only when this version changes. A prerelease tag
# (v1.2.0-rc.1) is checked by its base version.
#
# Usage: scripts/check-version.sh vX.Y.Z[-pre]
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

tag=${1:?usage: scripts/check-version.sh vX.Y.Z}
want=${tag#v}
want=${want%%-*}
status=0
for f in plugins/bulkhead/.claude-plugin/plugin.json plugins/bulkhead/.codex-plugin/plugin.json; do
  got=$(jq -r .version "$f")
  if [[ $got != "$want" ]]; then
    echo "$f: version $got does not match tag $tag" >&2
    status=1
  fi
done
exit "$status"
