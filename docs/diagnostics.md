# Checking the protection

[All documentation](README.md) · [Русская версия](ru/diagnostics.md)

- `bulkhead doctor`: is everything in place?
- `bulkhead check .env` or `bulkhead check -- git push`: what would happen to this file or command, and by which rule? It exits 1 when a file may not be read or a command would not simply run;
- `bulkhead log`: what was stopped, and why?

## doctor

`bulkhead doctor` checks that the protection is in place and exits 1 if it is not:

- the host settings hold the current rules and the hooks;
- the level, Codex trust and full access, and what each of them means;
- the settings are committed;
- how many rules about commands there are, and whether the aliases of your shell can be read;
- files that look like secrets but no rule covers;
- names of environment variables that look like secrets (`*TOKEN*`, `*API_KEY*`), never their values.

The report is grouped into hosts, config, files and environment, and a line that starts with `->` says what to do. It covers the hosts you use and those set up in the project, and your own host settings after `install --user`. On a terminal the statuses are colored; `NO_COLOR=1` turns that off. The text is for people and may change between versions: in scripts and CI, go by the exit code.

In Codex it also tries to read every protected file through `codex sandbox`. It cannot see whether you approved the hooks in Codex: check that in `/hooks`.

## Journal

`bulkhead log` shows what the protection asked and denied in the latest session: module, rule, reason and the command, with secret values masked, whether you allowed an ask, and how many calls went through. Allowed calls are only counted, never recorded. Of a message held back it keeps the line and where the secret is from, not the text. `bulkhead log --list` lists the sessions, `bulkhead log <id>` picks one. The journal keeps one file per session in `~/.local/state/bulkhead/log` (`$XDG_STATE_HOME` when set) for 30 days or up to 50 MB in all, whichever comes first; `[log]` in your user config changes both.

With `verbose = true` under `[log]` the journal also records how each hook call went: how long it took, how many values were masked and from which file, whether they were known or guessed, and how each protected file was read. `bulkhead log --verbose` shows it. That helps when something is masked that should not be, or the other way round.

Secrets stay out of the journal in either mode. Nothing in it comes from the content of a protected file, key names included, and a refused command is masked more strictly than output: whatever looks like a secret is hidden. What cannot be masked is left out. A short password that is stored nowhere bulkhead knows of, typed right into a refused command, is the one thing it cannot recognize.
