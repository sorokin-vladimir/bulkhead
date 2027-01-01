---
name: commands
description: Rules about which commands you may run, held by bulkhead. Use when a command is refused as banned by a rule, when `rm -r` or `find -delete` is questioned or refused because it "deletes for good", when the person wants a command never run, or run only after asking them ("never push", "stop committing", "ask me before you merge"), or when they want such a rule lifted.
---

The person keeps some commands for themselves. A rule of theirs, written with `bulkhead ban`, is held by the hook, so it outlasts the session, unlike a line in `CLAUDE.md`. One rule is built in: deleting for good asks them first.

## A command is refused

The action behind the command is the person's, whichever command does it. Hand it over and go on:

1. Finish everything that does not depend on it.
2. Give the person the exact command in a code block, ready to run, with what it does in a sentence. For a commit that includes the message.
3. When the rest of the task waits for its result, say what you will do after it, and stop there.

- **The refusal says the text does not tell which command this is:** write the command out in full, without a variable or a substitution. If it is another command than the banned one, it runs.
- **The rule catches more than its author meant**, such as `git stash` stopping `git stash list`: say so and offer to lift it for the narrower command (see below). Until they do, it holds.
- **The person said no to an ask:** that answers this one call. Treat it as a refusal.

## Deleting for good

Before `rm -r` and `find -delete` the hook looks at the disk. What is committed without changes, a build folder git ignores, and what lies inside a temporary folder go without a question. About the rest the person is asked; in Codex, which cannot ask, the command is refused.

Write the deletion so that the hook can tell what goes:

- Name the folder itself: `rm -rf web/dist`. A variable set outside the line, a list from `xargs` and `find . -name x -delete` from the top of the project always raise the question.
- Make scratch folders with `mktemp -d`, and delete them in the same line or by their full path.

When you expect the question, first say in a sentence what will be lost and why it has to go: the person sees only the command and a count of files.

A no, or a refusal, is about the files and not about the command: they stay, whatever would remove them. Go on as in "A command is refused". When the text says it cannot tell what is deleted, write the path out and run it again.

To let one deletion through for good, the person adds it to `allow` under `[commands]` in `~/.config/bulkhead/config.toml`, such as `allow = ["rm -rf data"]`. That file is theirs to edit: show them the line.

## The person wants a command banned

Run `bulkhead ban "<command>"` when they ask for it. When they only correct you ("I told you not to push"), offer it.

A rule is the literal words of one command, and covers any further arguments. So go from what they mean to every command that does it, one call for each:

- "never commit": `git commit`, and `git merge`, `git rebase`, `git cherry-pick`, `git revert`, `git am`, which make commits too. Name the extra ones and let the person choose, since each takes something away from you both.
- A long option and its short form are two rules: `git push --force` and `git push -f`.

Options of `ban` go before the command:

- `--ask`: you may run it once they agree, each time.
- `--project`: into `.bulkhead.toml`, for everyone who works on the project. Only when they say it is for the others too: without it the rule is theirs, in all their projects.

Done when `bulkhead check -- <command>` shows `deny` or `ask` for every command they meant. Pass on what `ban` printed after the first line: it names what is still open, or what to commit. `nothing written` means the rule does not hold: say why, as printed.

## The person wants a rule lifted

Lifting a rule weakens the protection, so the change is theirs. Run `bulkhead unban "<command>"`, with `--project` for a rule in `.bulkhead.toml`: it changes nothing and prints a command. Show that command exactly as printed, in a code block, for their own terminal, and say in a sentence what it does. The hook refuses it to you.

`unban` takes a narrower command than the rule, too: with `git stash` banned, `bulkhead unban "git stash list"` prints a change that opens only that one.
