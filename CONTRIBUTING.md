# Contributing

[Русская версия](CONTRIBUTING.ru.md)

## Setup

[mise](https://mise.jdx.dev) pins every tool the repo needs: Go, the linters, GoReleaser and git-cliff.

```sh
mise install
mise run hooks     # the git hooks, once per clone
```

On macOS the `pre-push` hook runs the tests on the last commit of what you push, not on the files on disk, in about ten seconds, and stops the push when they fail. CI has no macOS, so this is the only place they run there.

## Checks

```sh
mise run check     # everything below, as CI runs it
```

| Task | What it checks |
|---|---|
| `vet`, `lint`, `test` | `go vet`, golangci-lint, the tests |
| `perf` | the hook, which runs on every tool call, stays within its time limits (`cmd/bulkhead/perf_test.go`) |
| `test-windows-build` | the tests compile for Windows |
| `actions` | GitHub Actions workflows (jactionlint) |
| `secrets` | the git history for secrets (betterleaks) |
| `typos` | spelling in code and docs |
| `shellcheck` | the scripts in `scripts/` |
| `release-config` | `.goreleaser.yaml` |

CI runs the tests on Linux and Windows. It leaves out macOS, since GitHub is short of its runners and gives up on jobs that wait too long, and `perf`: the limits fit one machine, and runners vary too much.

## Release

Needs a signing key (release commits and tags are signed) and the `HOMEBREW_TAP_TOKEN` secret in the repository: a token with write access to the contents of `sorokin-vladimir/homebrew-tap`.

```sh
mise run release-notes            # what goes into the next release
mise run release minor            # or major, patch, or an explicit 1.2.3
git push origin main --follow-tags
```

`feat` calls for minor, only `fix` for patch, a breaking change for major (minor while the version is 0.x). The task runs `scripts/release.sh`, which:

1. Checks that you are on `main`, the tree is clean and in sync with `origin`, and runs the tests. It runs on macOS only: the release workflow does not test there.
2. Takes the version from the latest stable tag and the bump, shows the release notes and asks to proceed.
3. Writes the version into both plugin manifests and generates `CHANGELOG.md`.
4. Makes a signed commit `chore: Release vX.Y.Z` and a signed annotated tag `vX.Y.Z`.

It does not push: review the commit and the tag, then push them with the command above.

The tag starts the `release` workflow:

1. The CI. It has no macOS: `scripts/release.sh` has run those tests before the tag, and the `pre-push` hook runs them again.
2. `scripts/check-version.sh`: the plugin manifests carry the tag's version. Claude Code offers a plugin update only when this version changes.
3. GoReleaser builds darwin, linux and windows on amd64 and arm64 and publishes a GitHub release with notes from git-cliff, `checksums.txt` signed with cosign and an SBOM per archive.
4. A build provenance attestation for every file in `checksums.txt`.
5. `scripts/update-formula.sh` pushes the formula to `sorokin-vladimir/homebrew-tap`. Tags with a suffix (`v1.2.0-rc.1`) become GitHub prereleases and skip Homebrew.

Watch it with `gh run watch`.

### When the release fails

- **Before the GitHub release exists** (CI, version check, GoReleaser at start): nothing is published. Fix it on `main`, then move the tag to the fix:

  ```sh
  git tag -d vX.Y.Z && git push origin :refs/tags/vX.Y.Z
  git tag -s vX.Y.Z -m 'Release vX.Y.Z' && git push origin vX.Y.Z
  ```

- **After it** (attestation, Homebrew): leave the tag where it is, since people may have downloaded the files. Re-run the failed job: `gh run rerun <run-id> --failed`. `update-formula.sh` pushes only when the formula changed, so a re-run is safe. When the fix needs new code, release a patch version.

### Order with sorokin-skills

The `sorokin-skills` marketplace lists this plugin from the default branch of this repository, without a version of its own. Release here first. Then push a marketplace or README change in `sorokin-skills`, if there is one: its links and commands should point at a release that exists.
