# Rules about commands

[All documentation](README.md) · [Русская версия](ru/commands.md)

"Never push" in `CLAUDE.md` or `AGENTS.md` is a request, and an agent may forget it in a long session. Put it into the config instead, and the hook refuses the command. There are no built-in rules: until you write one, this module does nothing.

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
