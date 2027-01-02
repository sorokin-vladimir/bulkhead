# cippus

[Русская версия](README.ru.md)

> **Not publicly released yet.** Until 1.0, commands, config and behavior may change without notice.

Keeps secret values out of the context of AI coding agents, and the commands you ban from running. For Claude Code and Codex, and for Antigravity, where it is [not checked live yet](docs/limits.md).

Say *KIP-us*. In Rome a cippus was a boundary stone, and such stones marked the line inside which nobody could carry weapons. Up to 0.6.3 the project was called bulkhead: [how to move](docs/from-bulkhead.md).

## What it does

**Secrets stay out of the agent's context.** The agent cannot read `.env`, keys and credentials, with its own tools or with a command. When a value shows up in some output all the same, the agent sees where it comes from instead:

```
DB_PASSWORD=[REDACTED:KEY:DB_PASSWORD]
```

Programs keep working: `npm test` may load `.env`, only the agent does not see the values. A message of yours with a secret in it is held back before it reaches the agent. More in [protected files](docs/secrets.md) and [output masking](docs/masking.md).

**Commands you ban do not run.** "Never push" in `CLAUDE.md` is a request the agent may forget. A rule is held by the hook:

```sh
cippus ban "git push"
```

It also stops `git -C ../lib push`, `cd x && git push` and your alias for it. Without any rule of yours, `rm -r` and `find -delete` ask you first when they would delete what neither git nor a new build brings back. More in [rules about commands](docs/commands.md).

Planned for 1.0: more destructive commands that ask first, such as `git reset --hard`, and `persistence`, which keeps the agent from planting what runs without it, such as git hooks and shell profiles.

## How it holds

- **The host's own rules** refuse the simple forms before anything runs.
- **Hooks** parse every command, nested shells and interpreters included, and refuse what breaks a rule.
- **Output masking** replaces the values that get through.
- **The OS sandbox**, with [`--strict`](docs/setup.md#levels), is the only layer that holds against a hostile agent. `gh`, `docker` and `ssh` do not work in it.

## Install

```sh
brew tap sorokin-vladimir/tap
brew trust sorokin-vladimir/tap
brew install sorokin-vladimir/tap/cippus
```

Binaries for macOS, Linux and Windows, building from source and the skills that teach the agent to work without the values and to respect your rules: [install](docs/install.md).

## Set up a project

For yourself, in all your projects at once:

```sh
cippus install --user
```

Or for everyone who works on a project: run this in its root and commit the files it writes.

```sh
cippus install
```

Both set up the hosts you use. In Codex, trust the project and approve the hooks in `/hooks`: it ignores them until then. Afterwards check that everything is in place:

```sh
cippus doctor
```

What is written where, and how to take it out again: [set up](docs/setup.md).

## Commands

| Command | What it does |
|---|---|
| `cippus protect <path>` | protects one more file or glob |
| `cippus unprotect <path>` | prints the command that opens it again |
| `cippus ban "<command>"` | bans a command; with `--ask` you are asked each time |
| `cippus unban "<command>"` | prints the command that lifts the ban |
| `cippus check <path>`, `check -- <command>` | tells what would happen, and by which rule |
| `cippus keys <file>` | lists the key names in a secrets file, without values |
| `cippus doctor` | checks that the protection is in place |
| `cippus log` | shows what was refused, and why |

The agent may run all of them. `unprotect` and `unban` only print a command, which the hook refuses to the agent: weakening the protection is up to you. `cippus help <command>` has the flags, and [config](docs/config.md) the settings.

## Limits

- **An agent set on getting past it can.** At the default level it can transform a value before printing it, for example. Against that, use `--strict` or a container.
- **A rule about a command does not see what the command starts.** `make release` or a script may still push.
- **MCP tools are not checked before they run.** Only their output is masked.
- **Exported variables reach the agent.** An `export GITHUB_TOKEN=...` in `~/.zshrc` is inherited by every agent you start. [Keep it in the Keychain](docs/environment.md) instead.
- **Antigravity and Windows are not checked live yet.**

The [full list](docs/limits.md) is longer. Read it before you rely on cippus.

## Documentation

- [Install](docs/install.md)
- [Set up](docs/setup.md)
- [Protected files](docs/secrets.md)
- [Output masking](docs/masking.md)
- [Rules about commands](docs/commands.md)
- [Config](docs/config.md)
- [Checking the protection: doctor, check and the journal](docs/diagnostics.md)
- [Limits](docs/limits.md)
- [Secrets in the agent's environment](docs/environment.md)
- [Coming from bulkhead](docs/from-bulkhead.md), the name of cippus up to 0.6.3
- [Coming from secret-guard](docs/secret-guard.md)

## License

[MIT](LICENSE)
