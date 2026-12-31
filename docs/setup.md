# Set up a project

[All documentation](README.md) · [Русская версия](ru/setup.md)

Run in the project root:

```sh
bulkhead install
```

It sets up every host you use, which it knows by `~/.claude`, `~/.codex` (or `$CODEX_HOME`) and `~/.gemini/antigravity-cli`, and every host the project already has hooks for. At the end it says which hosts were set up and which were skipped. `--host claude`, `--host codex` or `--host antigravity` sets up that one only, found or not.

It writes `.claude/settings.json` for Claude Code, `.codex/config.toml` and `.codex/hooks.json` for Codex, `.agents/hooks.json` for Antigravity, and keeps your own entries in them. Next to the Claude Code settings it keeps `.claude/bulkhead.json`, the list of entries it added itself: when your config stops yielding a rule, `install` removes it, and only it, so a rule you wrote by hand stays. Commit these files: the whole team gets the protection, and so does every worktree. `--dry-run` shows what would be written.

Codex needs two steps from you:

- **Trust the project.** Until it is trusted, Codex ignores the project's `.codex/config.toml` and hooks.
- **Approve the hooks.** Open `/hooks` in Codex and trust the bulkhead hooks. Codex asks again whenever a hook changes.

If you run Codex with full access (no sandbox), `install` leaves your mode alone and writes only the hooks.

Antigravity support is new and [not checked live yet](limits.md). It gets only the hooks, at every level. Its CLI, its app and its IDE read the same file, but only the CLI is what bulkhead is written for. In its own list, `/hooks`, the entry is called `bulkhead`.

Then check the result:

```sh
bulkhead doctor
```

`bulkhead help` lists every command, `bulkhead help <command>` (or `<command> --help`) shows its flags and examples, and `bulkhead docs` prints links to this guide.

## Set up every project at once

```sh
bulkhead install --user
```

This writes into your own host settings, `~/.claude/settings.json`, `~/.codex/hooks.json` and `~/.gemini/config/hooks.json`, and the hooks then run in every project, whether it has bulkhead or not. Nothing goes into the projects, so it protects you and not the others who work on them.

Hosts hold fewer rules of their own here than in a project, and the hooks do the rest:

- **Claude Code** gets bans for paths in your home folder, absolute paths and file names such as `.env`, anywhere below your home folder. A rule that starts at the root of a project, such as `secrets/**`, stays with the hook, and so does a rule your `allow` may make an exception to.
- **Codex** gets only the hooks. A read ban of its sandbox needs `bulkhead install` in the project, and so does `--strict`.

The hook lists the files of the folder a session starts in to know their values. In a very large folder, such as your whole home folder, that takes time, and after 60 seconds the hook refuses the call.

You can have both this and an install in the project. Claude Code runs the hook once then. Codex runs it twice: secrets stay masked, but the agent gets each masked output twice and the journal counts each allowed call twice.

Claude Code with `CLAUDE_CONFIG_DIR` set to another folder is not supported here.

## Keeping the rules current

A new version or a change to your config can add rules. When a session starts, bulkhead compares the project's host settings with the current rules. The first `install` on a terminal asks once what to do then, and saves the answer as `rules_update` in `~/.config/bulkhead/config.toml`:

- `install`: write the missing rules at the project's level, remove the ones bulkhead wrote that the config no longer yields, and show one line, such as `bulkhead updated .claude/settings.json: 2 new rules; review and commit it`;
- `report` (also when nothing was chosen): write nothing and show what to run, at every session start until it is done.

`--rules-update install|report` sets it without the question. A project can choose for itself with `rules_update` in `.bulkhead.toml`. Only projects where you ran `install` are touched, and the line goes to you, not to the agent. After `install --user` your own host settings are kept current in the same way, and only your config decides about them.

In Codex only the profile in `.codex/config.toml` is updated, from the next session. A changed hook in `.codex/hooks.json` runs only after you trust it in `/hooks`, so for that the line tells you to run `install`.

## Levels

| | Default | `--strict` |
|---|---|---|
| Claude Code | read bans, hooks, masking | plus the sandbox |
| Codex | read bans if you already run in the sandbox, hooks, masking | the sandbox profile always |
| Antigravity | hooks, masking | the same: its sandbox is yours to turn on |
| Your workflow | unchanged | network asks about domains; `gh`, `docker`, `ssh`, `open` fail inside the sandbox |

The default level adds protection without changing how the agent works. `--strict` adds a ban at the operating-system level: no process the agent starts can read a protected file, whatever the command looks like. Use it when that matters more to you than `gh` and `docker`.

## In VS Code

The Claude Code extension reads the same `.claude/settings.json` as the CLI, so the rules, the hooks and the skill work there too. Two things differ:

- **The integrated terminal.** The extension can read what you ran there, and neither read rules nor hooks filter that text. `install` therefore sets the extension's terminal tool to ask: you see the text before Claude gets it. Run `cat .env` in an outside terminal, not in the one VS Code shows to Claude.
- **Selected text.** The extension sends Claude the text you select in the editor. Keep secrets files closed, or turn off the extension's Attach Selection setting.

The extension bundles its own Claude Code, often older than your CLI. The hooks fail closed in every version, so a missing `bulkhead` blocks commands instead of letting them through.

Agents that do not read Claude Code or Codex settings, such as Copilot agent mode or Cline, get no protection from bulkhead.

## Take it out

`bulkhead uninstall` in a project, or `bulkhead uninstall --user` for your own settings, prints a command for you to read and run in your own terminal. It changes nothing itself, and the hook does not let the agent run the command. Only what `install` added goes; your config and the journal stay. Rules that were there before and are the same as bulkhead's own stay too, since they may be yours: `uninstall` says how many there are and in which file.

Remove the program last. Hooks that are still in a project refuse every call without it.
