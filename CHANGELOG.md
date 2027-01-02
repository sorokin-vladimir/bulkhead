# Changelog

Up to 0.6.3 cippus was called bulkhead. It grew out of secret-guard 0.4.1; that history lives in the [secret-guard repository](https://github.com/sorokin-vladimir/secret-guard).

## 0.7.0 - 2027-01-02

### Coming from bulkhead

bulkhead is called cippus from this version on. Install it next to bulkhead, then run `cippus install --user` and `cippus install` in each project that has bulkhead's files. It replaces the hooks and the Codex profile of bulkhead, takes over the rules it wrote, and copies your settings. In Codex, trust the new hooks in `/hooks` afterwards.

Until a project has moved, its `.bulkhead.toml` still counts. Keep bulkhead installed until every project has: without the program its hooks refuse every command. [Coming from bulkhead](https://github.com/sorokin-vladimir/cippus/blob/main/docs/from-bulkhead.md) has the steps.

### Features

- [breaking] Rename bulkhead to cippus
- Take over what bulkhead has set up

## 0.6.3 - 2027-01-02

### bulkhead becomes cippus

This is the last version under the name bulkhead. The project goes on as cippus, starting with 0.7.0. Until that is out there is nothing to do: bulkhead keeps protecting as before.

Then install cippus next to bulkhead and run `cippus install` wherever bulkhead is set up. Remove bulkhead last: without the program its hooks refuse every command. [How to move](https://github.com/sorokin-vladimir/bulkhead/blob/main/docs/from-bulkhead.md) has the steps.

### Features

- Announce the new name, cippus

### Documentation

- Say whose question Claude Code shows

### Tests

- Make the missed deadline tests steady

## 0.6.2 - 2027-01-01

### Features

- Teach the agent about deleting for good

## 0.6.1 - 2027-01-01

### Fixes

- Read Git Bash paths before a deletion

## 0.6.0 - 2027-01-01

### Features

- Ask before deleting files for good

### Fixes

- Ship the English docs in release archives
- **deps:** Update module github.com/bmatcuk/doublestar/v4 to v4.10.9
- Say a held back message is in the input

## 0.5.0 - 2026-12-31

### Features

- Hold back messages with a secret in them
- Add an agent skill for rules about commands

### Fixes

- Check that Codex hooks are committed

### Tests

- Make two tests fail on what they guard

## 0.4.1 - 2026-12-31

### Documentation

- Split the README into a short one and docs/

## 0.4.0 - 2026-12-31

### Features

- Add ban and unban for command rules
- Count the rules uninstall leaves behind

### Fixes

- Mask values from YAML with mistakes in it
- Do not name a sandbox in the keys answer
- Suggest --user to who installs for all projects

### Refactoring

- Share file writing and hook lookup

## 0.3.0 - 2026-12-31

### Features

- Support Antigravity as a third host

### Fixes

- Count hooks for fewer tools as outdated

### Documentation

- Say that Antigravity is not checked live
- Name 0.3.0 as the first with Antigravity

## 0.2.0 - 2026-12-30

### Features

- Hold the agent to rules about commands
- Follow aliases in rules about commands
- Report rules about commands in doctor

### Fixes

- Judge the commands of the Monitor tool

### Performance

- Read each address only once when masking

### Refactoring

- Move command parsing to its own package

### Documentation

- Describe the rules about commands

## 0.1.2 - 2026-12-30

### Fixes

- Close three gaps in masking by name

## 0.1.1 - 2026-12-29

### Features

- Mask keys of over 200 services by format
- Mask secrets by the name next to them
- Add user-level install and uninstall

### Fixes

- Mask secrets that Codex cuts in half

### Performance

- Keep the hook fast in large projects

### Documentation

- Teach the skill the new stubs and uninstall

### Tests

- Measure masking on marked cases
- Skip time limits under the race detector

### Build and CI

- Keep the release notes
- Update the pinned tools
- Let Renovate update tools and modules
- Mark direct modules as direct

## 0.1.0 - 2026-12-24

### Coming from secret-guard

Run `bulkhead install` in each project. It replaces the hooks and the Codex profile of secret-guard, takes over the rules it wrote, and moves your settings to `~/.config/bulkhead/config.toml` and `.bulkhead.toml`. In Codex, trust the new hooks in `/hooks` afterwards.

A project config can no longer open a file (`allow`) or drop the built-in list (`use_defaults = false`), since it comes with the repository. `install` prints the line to put into your user config instead.

Keep secret-guard installed until every project has moved: without the program its hooks refuse every command. The [documentation](https://github.com/sorokin-vladimir/bulkhead/blob/main/docs/secret-guard.md) has the details.

### Features

- Remove rules the config no longer yields
- Let only the user config weaken protection
- Add protect, unprotect, help and docs
- Replace secret-guard in place on install
- Keep a journal of asks and denials
- Teach the skill to protect and check files
- Mask secrets in YAML, netrc and other files
- Add a verbose journal of masking
- Mask values of protected home files
- Mask the output of failed commands
- Let unprotect print the change to make
- Let curl send a token it does not show
- Let curl send a token from a variable
- Set up every host you use in one install
- Show what modules decide about a path
- Group doctor output by hosts and files

