---
name: secret-guard
description: Working with protected secrets files (.env, keys, credentials) you may not read. Use whenever a task touches .env or another secrets file, such as listing its keys, checking a variable, or running code that needs a secret, when reading such a file is denied, or when output shows [REDACTED:...].
---

secret-guard keeps secret values (`.env`, keys, credentials) out of your context. The person set it up on purpose: the permission rules that deny reading these files come from it, and a refusal from it is the protection working as intended. Each question you have about a secret has an answer that does not show the value:

- **Which keys a file holds:** `secret-guard keys <file>`. The call comes back refused, with the key list in the reason: that list is the answer.
- **Whether a path is protected:** `secret-guard check <path>`. Exit code 1 means protected, and the output names the rule. A path reported read-only you may read but not change.
- **Whether a variable is set:** `test -n "$NAME" && echo set`.
- **A program needs the secret:** run the program itself (`npm test`, `go run .`, `docker compose up`). It reads the file inside its own process, and that is allowed.
- **`[REDACTED:KEY_NAME]` in output:** the value is there and it is the one stored under KEY_NAME. Reason about it by name: present, loaded, passed where it belongs. A lowercase kind such as `[REDACTED:github-token]` means a token recognized by its format, stored under no known key: when it sits in a file that is not protected, tell the person where.
- **A key is missing or needs a new value:** tell the person which key, in which file, and what it is for. They edit the file. Templates such as `.env.example` you edit yourself.

## When a command is refused

Read the reason: it names what matched. Answer the same question with one of the ways above. When none of them fits and the task truly needs the value, stop and tell the person what you need and why. The decision is theirs.

A refusal on `.sorokin-skills.toml` or the host settings (`.claude/settings.json`, `.codex/`) means the change would touch the protection itself. A refusal on another read-only file, such as a tool's config, means the person keeps its changes for themselves. In both cases describe the change to the person and let them make it.
