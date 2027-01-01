# Rules about commands

[All documentation](README.md) · [Русская версия](ru/commands.md)

"Never push" in `CLAUDE.md` or `AGENTS.md` is a request, and an agent may forget it in a long session. Put it into the config instead, and the hook refuses the command. One rule is built in: [deleting for good](#deleting-for-good) asks you first.

To keep commits and pushes for yourself:

```toml
# ~/.config/bulkhead/config.toml
[commands]
deny = [
  "git commit", "git push",
  "git merge", "git rebase", "git cherry-pick", "git revert", "git am",   # these make commits too
]
ask = ["gh pr merge"]
```

A command under `deny` does not run: the agent is told to leave it to you and to go on with the rest of the task. For one under `ask` Claude Code and Antigravity ask you every time. Codex hooks cannot ask, so there it is refused, unless you set `ask = "allow"` under `[codex]`.

A rule is the words of a command:

- it covers any further arguments: `git push` also stops `git push origin main`;
- the way it is written does not matter: `git -C ../lib push`, `/usr/bin/git push`, `cd x && git push`, `sudo git push`, `sh -c "git push"`, and an alias of git or, in Claude Code, of your shell. A mention passes, as in `git commit -m "fix git push"`;
- options may stand anywhere, and short ones in any group: `rm -rf` also stops `rm -r -f`. A long option is not matched with its short form, so `git push --force` lets `git push -f` through: write both;
- one word bans the whole program: `sudo`;
- it is taken literally. `git commit` does not ban `git merge`, which is why the example names both.

When the text does not tell which command runs, as in `git "$cmd"`, the rules for `git` hold, and the agent is asked to write it out.

A project may add rules in its `.bulkhead.toml`, for everyone who works on it. Exceptions go into your user config only, and also lift a rule that came with a project:

```toml
[commands]
deny = ["git stash"]
allow = ["git stash list"]
```

`bulkhead ban` writes a rule for you and keeps the rest of the file as it is:

```sh
bulkhead ban "git push"
bulkhead ban --ask "gh pr merge"
bulkhead ban --project "npm publish"   # into .bulkhead.toml, for everyone
```

Without `--project` the rule goes into your user config, unlike `protect`, which writes to the project's. The agent may run `ban`, since it only tightens: it turns an `ask` into a `deny`, never the other way round. When an `allow` wins over the whole rule, it writes nothing and names that `allow`.

`bulkhead unban "git push"` is the way back. Like `unprotect`, it changes nothing itself and prints a command for you to run in your own terminal; the hook refuses that command to the agent. When only a wider rule or one of the project covers the command, what it prints adds an `allow` to your user config. `unban --project` takes the rule out for everyone.

`bulkhead check -- git push origin main` shows what a command would get.

## Deleting for good

Before `rm -r` or `find -delete` runs, bulkhead looks at what it would delete, and asks you when neither git nor a new build brings that back:

> bulkhead: `rm -rf data` deletes data for good: 14 files that git does not have. Allow it?

There is no question when everything the command names is one of these:

- committed without changes;
- a folder that git ignores and a build or an install makes again, such as `node_modules`, `dist` or `.venv`. Being ignored alone is not enough, since `data/` with a local database is often ignored too;
- inside a folder for temporary files: `/tmp`, `/var/tmp`, `/var/folders`, `$TMPDIR`, or what `mktemp` made. Such a folder as a whole still asks;
- not there.

About anything else you are asked: what is outside the project, the project itself, `.git`, a command on another machine or in a container, and a path the text does not tell, as in `rm -rf "$dir"`. `find` is judged by the folder it starts from, whatever its filters say. In Codex, which cannot ask, the command is refused, as for a rule under `ask`.

To open one command, allow it in your user config. To turn the questions off, use `destructive`; a project may only turn them on:

```toml
[commands]
allow = ["rm -rf data"]
destructive = "off"
```
