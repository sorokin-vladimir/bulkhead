# Changelog

## 0.4.1 - 2026-12-15

### Fixes

- Stop doctor flagging docs and source code

## 0.4.0 - 2026-12-15

### Features

- Mask tokens by their known formats

### Tests

- Allow the token placeholder in secret scan

### Build and CI

- Release without waiting for macOS runners

## 0.3.2 - 2026-12-15

### Fixes

- Let free text that names a secrets file pass

## 0.3.1 - 2026-12-15

### Fixes

- Keep personal rules out of committed settings
- Print the excludes path with / on Windows

## 0.3.0 - 2026-12-13

### Features

- Keep host rules current at session start

## 0.2.0 - 2026-12-13

### Features

- Add read-only files to the config

### Fixes

- Refuse shell writes to the protection itself

## 0.1.2 - 2026-12-10

### Fixes

- Fail closed in older Claude Code, ask on terminal

### Documentation

- Describe what is covered in VS Code

## 0.1.1 - 2026-12-10

### Fixes

- Mask secret environment values in output
- Trigger the skill on any secrets file task

### Documentation

- Describe checks and the release flow
- Outline install steps, drop the status line
- Say where to turn on plugin auto-update

### Build and CI

- Add release script

## 0.1.0 - 2026-12-10

### Features

- Add check and keys commands
- Translate rules into host read bans
- Add install command for Claude Code and Codex
- Add doctor; make the sandbox opt-in
- Add hooks that block reads and mask secrets
- Install hooks and check them in doctor
- Add plugin with the secret-guard skill
- Add version command

### Documentation

- Describe setup, levels and limits in README
- Describe Homebrew, plugins and verification
- Trust the tap before installing with Homebrew

### Build and CI

- Allowlist test placeholders in secret scan
- Test on Linux, macOS and Windows
- Release with GoReleaser and a Homebrew tap
- Write release notes outside the checkout

