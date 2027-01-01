# Config

[All documentation](README.md) · [Русская версия](ru/config.md)

There are two files, and their lists add up:

- `~/.config/bulkhead/config.toml`, the user config: yours, for every project;
- `.bulkhead.toml` in the root of a project: committed, for everyone who works on it.

After changing one, run `install` again, or let the next session start [bring the rules up to date](setup.md#keeping-the-rules-current). Rules about commands need neither: they hold from the next call.

**The project config only tightens.** It comes with the repository, also with one you cloned from someone else, so it cannot lift the protection it is under. Only the user config may:

```toml
# ~/.config/bulkhead/config.toml
rules_update = "install"     # see setup.md

[secrets]
allow = ["deploy/schema.json"]   # open a file a rule would protect
# use_defaults = false           # drop the built-in list
# enabled = false                # turn the module off; self-protection stays
# mask_docs = true               # see masking.md
# mask_failed = false            # see masking.md
# ignore_formats = ["twilio-key"]  # see masking.md
# mask_names = "output"          # see masking.md
# prompts = "off"                # see masking.md

[commands]                   # see commands.md
allow = ["git stash list"]       # run it whatever a rule says
# destructive = "off"            # do not ask before deleting for good
# enabled = false                # turn the module off

[codex]
ask = "deny"                 # Codex hooks cannot ask: deny (default) or allow

[log]
max_age_days = 30
max_size_mb = 50
# verbose = true             # see diagnostics.md
```

In Claude Code the rules of the project the session started in hold for the whole session, wherever the agent moves with `cd`. When it moves into another repository, a nested one or a worktree, the rules of that one hold as well.

Entries that weaken the protection have no effect in `.bulkhead.toml`: `install`, the session start line and `doctor` name them, since a repository that tries to open itself up is worth a look. A key bulkhead does not know is an error in either file, so a typo never leaves a file unprotected without a word.

Rules from your user config are yours, not the project's, so they stay out of the files you commit. In Claude Code they go into `.claude/settings.local.json`; when git does not ignore that file yet, `install` adds it to the repository's own `.git/info/exclude`, and it never writes your rules into a file git tracks. The committed Codex profile leaves them out; there the hook holds them. Rules of yours that secret-guard put into `.claude/settings.json` move to the local file at the next `install` or session start.

No host can ban a glob minus an exception. When your `protect` glob covers an allowed file, `install` writes the files it protects now one by one, and `doctor` tells you when new files need another `install`. Rules for your home folder never go into the committed Codex config, since they would carry your username.
