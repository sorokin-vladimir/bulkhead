# Install

[All documentation](README.md) · [Русская версия](ru/install.md)

**Homebrew** (macOS, Linux). Homebrew installs from a third-party tap only after you trust it:

```sh
brew tap sorokin-vladimir/tap
brew trust sorokin-vladimir/tap
brew install sorokin-vladimir/tap/cippus
```

**Prebuilt binaries** for macOS, Linux and Windows are on the [releases page](https://github.com/sorokin-vladimir/cippus/releases). **From source** (Go 1.27):

```sh
go install github.com/sorokin-vladimir/cippus/cmd/cippus@latest
```

The hooks call `cippus` from `PATH`. If the binary is missing, they refuse every command instead of letting it through.

## The agent skill

Two skills go with cippus. `secrets` tells the agent why reads are refused and how to work without the values, `commands` what to do about a banned command and how to write a rule when you ask for one. They ship as one plugin in the [sorokin-skills](https://github.com/sorokin-vladimir/skills) marketplace, next to other skills of the same author.

**Claude Code**

```
/plugin marketplace add sorokin-vladimir/skills
/plugin install cippus@sorokin-skills
```

Then turn on auto-update: in `/plugin`, open the **Marketplaces** tab, select `sorokin-skills` and turn it on there. Claude Code leaves it off for third-party marketplaces.

**Codex**

```sh
codex plugin marketplace add sorokin-vladimir/skills
codex plugin add cippus@sorokin-skills
```

Codex picks up the plugin in a new session.

**Other agents**

```sh
npx skills add sorokin-vladimir/cippus
```

## Verify a download

Each release signs `checksums.txt` with [cosign](https://docs.sigstore.dev/) through GitHub, with no key to manage. Download `checksums.txt` and `checksums.txt.sigstore.json` next to your archive:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/sorokin-vladimir/cippus/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

The first command shows that `checksums.txt` came from the release workflow of this repository, the second that your file matches it. Each archive also carries a build provenance attestation, which the [GitHub CLI](https://cli.github.com/) checks on its own:

```sh
gh attestation verify <file> --repo sorokin-vladimir/cippus \
  --signer-workflow sorokin-vladimir/cippus/.github/workflows/release.yml
```

Releases up to 0.6.3 came out as bulkhead and are signed under that name: for them, write `bulkhead` in place of `cippus` in the identity and the workflow.
