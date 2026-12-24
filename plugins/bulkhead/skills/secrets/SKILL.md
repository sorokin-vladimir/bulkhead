---
name: secrets
description: Working with protected secrets files (.env, keys, credentials) you may not read. Use when a task touches .env or another secrets file (its keys, a variable, code that needs a secret), when reading one or running a command is denied, when output shows [REDACTED:...], or when the person asks to protect a file or open one up.
---

bulkhead keeps secret values (`.env`, keys, credentials) out of your context. The person set it up on purpose: the permission rules that deny reading these files come from it, and a refusal from it is the protection working as intended. Each question you have about a secret has an answer that does not show the value:

- **Which keys a file holds:** `bulkhead keys <file>`, one file, as a call of its own with nothing else in the command. The call comes back refused, with the key list in the reason: that list is the answer. `no key names in this file` is an answer too: the file is there, and what it holds has no name, as in a key file or a lone token. Take it as present and go on.
- **Whether you may read a path:** `bulkhead check <path>`. Exit code 1 means you may not, and the output says why. A path reported read-only you may read but not change.
- **Whether a command would pass:** `bulkhead check -- <command>` shows what each module decides, as the hook would, without running it.
- **Whether a variable is set:** `test -n "$NAME" && echo set`.
- **A program needs the secret:** run the program itself (`npm test`, `go run .`, `docker compose up`). It reads the file inside its own process, and that is allowed.
- **A request needs a token:** let `curl` send it in place, `curl -H "Authorization: Bearer $(gh auth token)" ...` or `"Bearer $GITHUB_TOKEN"`. You see only the reply. This works for the output of a secret manager and for a variable, without `-v` or `--trace`, which show what is sent.
- **`[REDACTED:KIND:NAME]` in output:** the value is there, and the stub says where it comes from. Reason about it by name: present, loaded, passed where it belongs.
  - `KEY:DB_PASSWORD`: stored under this key in a protected file. `HOST:db.example.com`: the password for this host.
  - `ENV:GITHUB_TOKEN`: the value of this environment variable.
  - `FORMAT:github-token`: a token recognized by its look, stored under no known key. When it sits in a file that is not protected, tell the person where.
  - `ERROR:masking-failed`: the whole output is withheld, because bulkhead could not mask it. The tool did run, so do not repeat a call that changes something. Ask the person to run `bulkhead doctor`.
  - `FILE:secrets/prod`: from this protected file, which gives no key. This kind can be a guess. When the hidden text is plainly no secret, such as a name or a version, tell the person so, and that if nothing in the whole file is secret they can open it (see below). That opens every value in the file, so the decision is theirs.
- **`[bulkhead: the command failed with exit code N]` at the end of output:** the command failed, although the call counts as successful, also for a background command reported as finished with code 0. Go by this line. It is not part of the program's own output.
- **A key is missing or needs a new value:** tell the person which key, in which file, and what it is for. They edit the file, or create it when there is none yet: give them the command, such as `cp .env.example .env`. Templates such as `.env.example` you edit yourself, unless the person protected that one too.

## Choosing what is protected

- **The person wants a file protected:** run `bulkhead protect <path>`, or `bulkhead protect --readonly <path>` for a file you may read but not change. It adds the rule, updates the host settings and says what to commit. Pass on that last line. Exit code 1 with `nothing written` means the file is still open to you, because an `allow` wins over the new rule: say so, and pass on what the output tells the person to do.
- **The person wants a protected file opened up:** that weakens the protection, so the change is theirs to make. Run `bulkhead unprotect <path>`: it changes nothing and prints a command. Show the person that command exactly as printed, in a code block, to run in their own terminal, and say in a sentence what it opens. Do not run it, shorten it or put together one of your own: the hook refuses it to you, and the person has to see what bulkhead wrote.

## When a command is refused

Read the reason: it says what was refused and by which rule. Answer the same question with one of the ways above. When none of them fits and the task truly needs the value, stop and tell the person what you need and why. The decision is theirs.

A refusal on `.bulkhead.toml`, `~/.config/bulkhead/`, the host settings (`.claude/settings.json`, `.claude/bulkhead.json`, `.codex/`) or the `bulkhead` program means the change would touch the protection itself. A refusal on another read-only file, such as a tool's config, means the person keeps its changes for themselves. In both cases describe the change to the person and let them make it.

`bulkhead log` shows the asks and refusals of the latest session, when the person wants to know what was stopped and why. When they ask why something was or was not masked, `bulkhead log --verbose` tells which file each value came from and which files were skipped, for calls made since they set `verbose = true` under `[log]` in `~/.config/bulkhead/config.toml`.
