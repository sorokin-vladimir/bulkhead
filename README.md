# bulkhead

[Русская версия](README.ru.md)

> **Not publicly released yet.** Until 1.0, commands, config and behavior may change without notice. For now bulkhead does what [secret-guard](https://github.com/sorokin-vladimir/secret-guard) did and holds agents to your own rules about commands; more comes with 1.0.

Keeps secret values out of AI coding agents' context, and the commands you ban from running. For Claude Code and Codex, and from 0.3.0 for Antigravity, [not checked live yet](#limits).

## Modules

bulkhead is built from modules, each with its own promise. A module judges what the agent is about to do; the host adapters turn its rules into what each host can enforce.

| Module | Promise | Status |
|---|---|---|
| `secrets` | secret values do not reach the agent's context | in 0.1 |
| `commands` | the commands you ban do not run, and others run only when you agree | [your own rules](#rules-about-commands) in 0.2; a built-in list of destructive commands planned for 1.0 |
| `persistence` | the agent cannot plant what runs without it: shell profiles, git hooks, agent instructions | planned for 1.0 |

Each module works through layers, and each layer holds a different part of the promise:

- **host rules**: the host refuses on its own, before any hook, but only the simple forms;
- **hooks**: every call of the host's own tools is parsed and judged, nested shells and interpreters included; they do not check MCP tools before they run, and fall short against an agent set on getting past them;
- **output masking**: what got through anyway reaches the agent with the values replaced;
- **the OS sandbox** (`--strict`): the only layer that holds against a hostile agent, at the cost of tools that need exceptions.

[Limits](#limits) says what each of them misses.

## How it works

One config lists the protected files (`.env`, keys, credentials). From it, bulkhead sets up three layers:

1. **The host's own read ban.** In Claude Code: `permissions.deny` rules for `Read` and `Edit`. In Codex: a permission profile with `deny` paths. These stop the agent's file tools and plain read commands (`cat`, `head`, `grep`, `cp`).
2. **Hooks** check every command before it runs. They parse it as a shell script and refuse what would show a secret: a protected path anywhere in it, including nested `bash -c`, `eval`, `xargs` and `python -c`; environment dumps (`env`, `printenv`); secret managers (`op read`, `security find-generic-password -w`).
3. **Output masking.** When any tool output holds a value from a protected file, or the value of an environment variable whose name looks like a secret (`GITHUB_TOKEN`, `DB_PASSWORD`), the agent sees a stub instead, which names the source but not the value. Tokens with a known format are masked wherever they come from: private key blocks, JWTs, and the keys of over 200 services, such as GitHub, GitLab, AWS, Google, OpenAI, Anthropic, Slack and Stripe. Keys that a service means to be public and keys of its test mode stay readable.

| Stub | Where the value comes from |
|---|---|
| `[REDACTED:KEY:DB_PASSWORD]` | stored under this key in a protected file |
| `[REDACTED:HOST:db.example.com]` | the password for this host, from `.netrc`, `.pgpass`, `.git-credentials` or `.npmrc` |
| `[REDACTED:FILE:secrets/token]` | in this protected file, without a key |
| `[REDACTED:ENV:GITHUB_TOKEN]` | the environment variable |
| `[REDACTED:FORMAT:github-token]` | a token recognized by its look |
| `[REDACTED:NAME:DB_PASSWORD]` | a value bulkhead does not know, but the name next to it says what it is |

When masking itself fails, on a broken config for example, or takes over a minute, the agent gets `[REDACTED:ERROR:masking-failed]` in place of the whole output. `bulkhead doctor` shows what is wrong, and names protected files it could not take values from.

Masking reads dotenv, JSON, YAML, TOML and INI files and the four credential files above. In a file of another format it takes for a secret what looks like one: pieces of 12 or more characters with both letters and digits, except paths and file names. It finds a value also as JSON or a URL would show it.

Protected files outside the project count too: credentials in your home folder, SSH keys in `~/.ssh`, and whatever your own `~/` and absolute patterns cover. In the configs of `aws`, `kubectl`, `docker`, `gh` and PyPI only the credentials are masked, so your login or a cluster name stays readable.

The agent can still learn which keys exist: `bulkhead keys .env` prints names without values. Programs that read secrets themselves keep working: `npm test` may load `.env`, and the agent does not see the values.

## Install

Three steps: install the binary (below), set it up [in a project](#set-up-a-project) or [for all your projects at once](#set-up-every-project-at-once), and optionally add [the agent skill](#the-agent-skill).

**Homebrew** (macOS, Linux). Homebrew installs from a third-party tap only after you trust it:

```sh
brew tap sorokin-vladimir/tap
brew trust sorokin-vladimir/tap
brew install sorokin-vladimir/tap/bulkhead
```

**Prebuilt binaries** for macOS, Linux and Windows are on the [releases page](https://github.com/sorokin-vladimir/bulkhead/releases). **From source** (Go 1.27):

```sh
go install github.com/sorokin-vladimir/bulkhead/cmd/bulkhead@latest
```

The hooks call `bulkhead` from `PATH`. If the binary is missing, they refuse every command instead of letting it through.

### The agent skill

The skill tells the agent why reads are refused and how to work without the values. It ships as a plugin in the [sorokin-skills](https://github.com/sorokin-vladimir/skills) marketplace, next to other skills of the same author.

**Claude Code**

```
/plugin marketplace add sorokin-vladimir/skills
/plugin install bulkhead@sorokin-skills
```

Then turn on auto-update: in `/plugin`, open the **Marketplaces** tab, select `sorokin-skills` and turn it on there. Claude Code leaves it off for third-party marketplaces.

**Codex**

```sh
codex plugin marketplace add sorokin-vladimir/skills
codex plugin add bulkhead@sorokin-skills
```

Codex picks up the plugin in a new session.

**Other agents**

```sh
npx skills add sorokin-vladimir/bulkhead
```

### Verify a download

Each release signs `checksums.txt` with [cosign](https://docs.sigstore.dev/) through GitHub, with no key to manage. Download `checksums.txt` and `checksums.txt.sigstore.json` next to your archive:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/sorokin-vladimir/bulkhead/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

The first command shows that `checksums.txt` came from the release workflow of this repository, the second that your file matches it. Each archive also carries a build provenance attestation, which the [GitHub CLI](https://cli.github.com/) checks on its own:

```sh
gh attestation verify <file> --repo sorokin-vladimir/bulkhead \
  --signer-workflow sorokin-vladimir/bulkhead/.github/workflows/release.yml
```

## Set up a project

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

Antigravity support is new and [not checked live yet](#limits). It gets only the hooks, at every level. Its CLI, its app and its IDE read the same file, but only the CLI is what bulkhead is written for. In its own list, `/hooks`, the entry is called `bulkhead`.

Then check the result:

```sh
bulkhead doctor
```

`bulkhead help` lists every command, `bulkhead help <command>` (or `<command> --help`) shows its flags and examples, and `bulkhead docs` prints links to this guide.

### Set up every project at once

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

### Take it out

`bulkhead uninstall` in a project, or `bulkhead uninstall --user` for your own settings, prints a command for you to read and run in your own terminal. It changes nothing itself, and the hook does not let the agent run the command. Only what `install` added goes; your config and the journal stay. Rules that were there before and are the same as bulkhead's own stay too, since they may be yours: `uninstall` says how many there are and in which file.

Remove the program last. Hooks that are still in a project refuse every call without it.

### Coming from secret-guard

Run `install` in the project as above. It replaces secret-guard's hooks and its Codex profile with bulkhead's, and takes over the rules secret-guard wrote, so a later config change can remove them. While `~/.config/bulkhead/config.toml` and `.bulkhead.toml` do not exist yet, it moves the `[secret_guard]` sections of `~/.config/sorokin-skills/config.toml` and `.sorokin-skills.toml` into them; the old files stay as they are. An `allow` or `use_defaults = false` from the old project file is not moved, since a project config may not weaken the protection: `install` prints the line to put into your user config instead. When one of the new files is there first, nothing is written into it: `install` and `doctor` name the rules it lacks, until you add them or remove the old file. `doctor` also names whatever else of secret-guard is left.

### Keeping the rules current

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

## What is refused

- reading a protected file with the agent's tools or any command: `cat .env`, `grep KEY .env`, `bash -c "cat .env"`, `python3 -c "open('.env')"`, `cat $(echo .env)`, a symlink to it, a path through variables (`cat "$HOME/.aws/credentials"`, `f=.env; cat $f`) or back and forth (`cat docs/../docs/../.env`); on macOS and Windows in any letter case, since `.ENV` opens the same file there;
- copying it elsewhere: `cp .env /tmp/x`, redirects;
- changing, removing or creating it: `echo A=1 >> .env`, `rm .env`, `rm -rf secrets`, `cp .env.example .env`. The file and its values are yours to write; `chmod` and `touch` pass, since they leave the content alone;
- the same inside other commands: `bash -lc "..."`, a heredoc or `echo "..." | sh`, `find -exec`, `docker exec app sh -c "..."`, `sudo -u root ...`;
- printing the environment: `env`, `printenv`, `export -p`, `set`, `ps eww`, `echo $GITHUB_TOKEN`;
- secret managers and tokens: `op read`, `vault read`, `kubectl get secret`, `aws ssm get-parameter --with-decryption`, `gcloud auth print-access-token`, `security find-generic-password -w`. One use passes, since the agent does not see the value: `curl -H "Authorization: Bearer $(gh auth token)" ...`, also in `-u "name:$(...)"`, `--oauth2-bearer` and `-d`, unless `curl` shows what it sends (`-v`, `--trace`). A variable with a secret name works too (`TOKEN=$(gh auth token); curl -H "... $TOKEN"`) while nothing else on the line uses it;
- changing the protection itself, with the agent's tools or a command (`sed -i`, `>`, `tee`, `cp`, `mv`, `rm`, `ln`, `rsync`, `curl -o`, `wget -O`), also as part of a whole folder or after `cd`: `.bulkhead.toml`, `~/.config/bulkhead/`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/bulkhead.json`, `.claude/bulkhead.local.json`, `~/.claude/settings.json`, `~/.claude/bulkhead.json`, `.codex/`, `.git/hooks/`, `~/.codex/config.toml`, `~/.codex/hooks.json`. The agent may still read these files. No config can take them off the list;
- replacing or removing the `bulkhead` program, or putting another one before it in `PATH`, since the hooks run whichever comes first;
- changing a [read-only file](#read-only-files) of your own, in the same ways;
- writing a stub such as `[REDACTED:KEY:DB_PASSWORD]` into a file with the agent's own tools, as it would replace the real value. A stub the file already has may stay.

The refusal tells the agent which rule matched and points it to `bulkhead keys`.

## Rules about commands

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

`bulkhead log` shows what the protection asked and denied in the latest session: module, rule, reason and the command, with secret values masked, whether you allowed an ask, and how many calls went through. Allowed calls are only counted, never recorded. `bulkhead log --list` lists the sessions, `bulkhead log <id>` picks one. The journal keeps one file per session in `~/.local/state/bulkhead/log` (`$XDG_STATE_HOME` when set) for 30 days or up to 50 MB in all, whichever comes first; `[log]` in your user config changes both.

With `verbose = true` under `[log]` the journal also records how each hook call went: how long it took, how many values were masked and from which file, whether they were known or guessed, and how each protected file was read. `bulkhead log --verbose` shows it. That helps when something is masked that should not be, or the other way round.

Secrets stay out of the journal in either mode. Nothing in it comes from the content of a protected file, key names included, and a refused command is masked more strictly than output: whatever looks like a secret is hidden. What cannot be masked is left out. A short password that is stored nowhere bulkhead knows of, typed right into a refused command, is the one thing it cannot recognize.

## Config

The built-in list covers dotenv files (`.env`, `.env.local`, `.env.production` and the like), keys (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`), `.netrc`, `.git-credentials`, `secrets/**`, and credentials in your home folder (`~/.aws/credentials`, `~/.kube/config`, `~/.npmrc`, `~/.config/gh/hosts.yml`). Templates stay readable: `.env.example`, `.env.sample`, `*.pub`. A glob in `protect` leaves them open; to protect one, name the file itself, as in `protect = [".env.example"]`.

Add your own in `.bulkhead.toml` in the project, or in `~/.config/bulkhead/config.toml`, the user config, for every project:

```toml
[secrets]
protect = ["config/master.key", "deploy/*.json"]
```

Or let bulkhead edit the file: `bulkhead protect config/vault.dat` adds the line (`--readonly` for a file the agent may read but not change, `--user` for your user config), shows the rule that covers the path now and updates the hosts already set up in the project. When an `allow` would open the path all the same, it writes nothing and names that `allow`. The agent may run it, since it only tightens.

`bulkhead unprotect <path>` is the way back, but it changes nothing itself. It prints a command for you to read and run in your own terminal:

```sh
patch /path/to/project/.bulkhead.toml <<'EOF' && cd /path/to/project && bulkhead install --host claude
@@ -1,2 +1,2 @@
 [secrets]
-protect = ["config/vault.dat", "deploy/*.json"]
+protect = ["deploy/*.json"]
EOF
```

A file protected by the built-in list or by a wider glob can only be opened by an `allow` in your user config, and the command adds it there. The agent may run `unprotect` and show you the command, but the hook refuses it the command itself. Compare what the agent shows with what you asked for, or run `unprotect` yourself.

Both files add up. `bulkhead check <path>` tells whether a path is protected and by which rule, and what each module decides about reading and changing it. After changing the config, run `install` again, or let the next session start [bring the rules up to date](#keeping-the-rules-current).

**The project config only tightens.** It comes with the repository, also with one you cloned from someone else, so it cannot lift the protection it is under. Only the user config may:

```toml
# ~/.config/bulkhead/config.toml
rules_update = "install"     # see "Keeping the rules current"

[secrets]
allow = ["deploy/schema.json"]   # open a file a rule would protect
# use_defaults = false           # drop the built-in list
# enabled = false                # turn the module off; self-protection stays
# mask_docs = true               # see "Documentation next to secrets"
# mask_failed = false            # see "Failed commands in Claude Code"
# ignore_formats = ["twilio-key"]  # see "Text that only looks like a token"
# mask_names = "output"          # see "Secrets known by their name"

[commands]                   # see "Rules about commands"
allow = ["git stash list"]       # run it whatever a rule says
# enabled = false                # turn the module off

[codex]
ask = "deny"                 # Codex hooks cannot ask: deny (default) or allow

[log]
max_age_days = 30
max_size_mb = 50
# verbose = true             # see "Journal"
```

In Claude Code the rules of the project the session started in hold for the whole session, wherever the agent moves with `cd`. When it moves into another repository, a nested one or a worktree, the rules of that one hold as well.

Entries that weaken the protection have no effect in `.bulkhead.toml`: `install`, the session start line and `doctor` name them, since a repository that tries to open itself up is worth a look. A key bulkhead does not know is an error in either file, so a typo never leaves a file unprotected without a word.

Rules from your user config are yours, not the project's, so they stay out of the files you commit. In Claude Code they go into `.claude/settings.local.json`; when git does not ignore that file yet, `install` adds it to the repository's own `.git/info/exclude`, and it never writes your rules into a file git tracks. The committed Codex profile leaves them out; there the hook holds them. Rules of yours that secret-guard put into `.claude/settings.json` move to the local file at the next `install` or session start.

Neither host can ban a glob minus an exception. When your `protect` glob covers an allowed file, `install` writes the files it protects now one by one, and `doctor` tells you when new files need another `install`. Rules for your home folder never go into the committed Codex config, since they would carry your username.

### Read-only files

Some files the agent should read but never change, such as a tool's config that sets what an agent may do through it. List them under `readonly`:

```toml
[secrets]
readonly = ["~/.config/tele/config.yml"]
```

Patterns work as in `protect`; a whole folder takes `/**`. The lists of the user and the project config add up, and they add to the built-in self-protection, never replace it. `allow` does not apply to them. A path in both `protect` and `readonly` stays protected.

In Claude Code a read-only file gets an `Edit` deny rule, which the sandbox also applies to commands; in Codex, read access in the profile. Codex takes read access only for an exact path or a whole folder, so its profile holds neither globs nor files in subfolders that match by name alone. Read-only paths in your home folder stay out of it too, as above. All of these the hook alone holds, and `doctor` names them. `bulkhead check` reports a read-only path and exits 0, since reading it is allowed.

### Documentation next to secrets

A document such as `secrets/README.md` is protected like any file in `secrets/`, so the agent cannot read it. Its text is mostly examples, though, so bulkhead does not look for values in it: an example token would get masked in every test that uses it. Documents are `*.md`, `*.markdown`, `*.rst` and `*.adoc`.

If you keep real passwords in such notes, set `mask_docs = true` under `[secrets]`. Either config may turn it on, and the project's cannot turn yours off. A document that `protect` names by its exact path is always searched for values.

### Secrets known by their name

A password has no format of its own. In the output of commands and MCP tools bulkhead goes by what stands next to it: `DB_PASSWORD=...`, `"client_secret": "..."`, `--password ...`, the password in `postgres://app:...@db`, an `Authorization` header, a session cookie, every value of a Kubernetes Secret. Variables, placeholders, file paths and plain words such as `required` stay readable.

`mask_names` under `[secrets]` says where this applies:

- `"output"`, the default: commands and MCP tools, but not the agent's file tools. Code is full of such names, and the agent writes back what it reads;
- `"all"`: in what the file tools show too;
- `"off"`: nowhere.

The project's config may only widen it. Known values and token formats are masked everywhere, whatever this setting says.

### Text that only looks like a token

When a stub such as `[REDACTED:FORMAT:twilio-key]` hides something that is no secret, turn that format off in your user config with the name from the stub:

```toml
[secrets]
ignore_formats = ["twilio-key"]
```

Values bulkhead knows, from a protected file or the environment, stay masked whatever they look like. `doctor` names an entry that no format has. In the project's config the setting has no effect, since it weakens the protection.

### Failed commands in Claude Code

Claude Code does not let a hook replace the output of a failed command, so a failing test that prints a secret would show it. bulkhead therefore makes such a command end as a successful one, with its real result as the last line:

```
[bulkhead: the command failed with exit code 1]
```

The command itself and your permission rules for it stay as they are. The price:

- Claude Code shows the call as successful;
- your own `PostToolUseFailure` hooks do not run for Bash;
- a background command that fails is reported as finished with code 0, and the real code is in its output.

If that gets in your way, set `mask_failed = false` under `[secrets]` in your user config: the output of failed commands then reaches the agent unmasked. It takes effect from the next session.

## In VS Code

The Claude Code extension reads the same `.claude/settings.json` as the CLI, so the rules, the hooks and the skill work there too. Two things differ:

- **The integrated terminal.** The extension can read what you ran there, and neither read rules nor hooks filter that text. `install` therefore sets the extension's terminal tool to ask: you see the text before Claude gets it. Run `cat .env` in an outside terminal, not in the one VS Code shows to Claude.
- **Selected text.** The extension sends Claude the text you select in the editor. Keep secrets files closed, or turn off the extension's Attach Selection setting.

The extension bundles its own Claude Code, often older than your CLI. The hooks fail closed in every version, so a missing `bulkhead` blocks commands instead of letting them through.

Agents that do not read Claude Code or Codex settings, such as Copilot agent mode or Cline, get no protection from bulkhead.

## Limits

- **No defense against a hostile agent.** At the default level, an agent set on it can transform a value before printing it (base64, one character at a time) and get past masking. Against that, use `--strict`, or run the agent as another user or in a container.
- **Writes are caught by the command, not by the file.** At the default level the hook knows the usual ways to write a file. A program that writes on its own, such as a script the agent saved first, `git clean`, `git checkout` or an unpacked archive (`tar`, `unzip`), gets past it. Such a script can also rewrite bulkhead's own config; only `--strict` holds against that. Removing a folder that has a protected file somewhere inside, such as `rm -rf apps/web` with its `.env`, passes too: only a folder a rule names, such as `secrets/`, is refused.
- **Commands that go through many files are not refused.** `grep -r`, `find -exec cat {} +` or a copy of the whole project may read a protected file without naming it. Their output is masked like any other.
- **Exported variables are not files.** An agent started from your shell inherits them. Masking hides the values of secret-looking names wherever they show up, `~/.zshenv` included, but a secret under another name without a well-known format, or a program that uses the variable on the agent's behalf, gets past it. See below.
- **A secret without a format or a telling name is not masked** when bulkhead does not know its value: a random string alone in a line looks the same as a commit hash or a request id. Neither is a one-time code, or a password in a sentence.
- **Values that look like ordinary words are not masked.** A value from a protected file is masked when it has two kinds of characters (letters and digits, say) or 16 characters at least, and only as a word of its own. So `password` or `development` in a `.env` does not garble every text that uses the word; reading the file stays denied. Such a value is a weak secret anyway.
- **In a file of an unknown format masking guesses.** A password without digits, or shorter than 12 characters, is missed there unless it is the only word in the file or stands in a `KEY=value` line. An ordinary name with digits may get masked: if nothing in the file is secret, open it with `bulkhead unprotect <path>`.
- **A very wide pattern outside the project is not masked.** Masking looks at 2000 files and folders at most for each `~/` or absolute pattern, since it runs on every call. What `~/**/*.vault` covers beyond that stays banned from reading, but its values are not looked for in output. Name the folder instead: `~/vault/**`.
- **Some failures in Claude Code are not masked.** The output of a failed command stays as it is when the command replaces or kills its own shell (`exec`, `kill $$`), sets an `EXIT` trap of its own, or runs on Windows. The error of a failed MCP tool cannot be masked either. For failed commands in Codex this is not checked yet.
- **The lines of a Monitor in Claude Code are not masked.** Its command is checked before it starts, like any other, but each line it prints reaches the agent as a message, which a hook cannot change.
- **Antigravity is not checked live yet.** Its adapter follows the documentation of its hooks and passes tests against it, but no session of Antigravity has run with it. Until then, do not rely on it there.
- **Antigravity runs a call when its hook is cut off.** It takes no failure of a hook for a refusal, so bulkhead answers with one itself when something goes wrong, also when it is not installed. What is left is a hook that is killed or runs out of its 90 seconds. At a session start nothing is said about outdated hooks either, since only the model would read it: `bulkhead doctor` tells.
- **Codex shows the output of a running command unmasked.** It calls the hook only when the command ends, so what the agent reads before that, from a dev server for example, does not pass through bulkhead.
- **Codex cuts the middle out of a long output before the hook gets it.** A piece of a known value or token next to the gap is masked from four characters on. The end of a token bulkhead does not know is masked there only when it looks like a secret.
- **What an agent types into a running shell gets past the hooks in Codex.** An agent that starts `sh` and then sends it `git push` or `cat .env` is not stopped, and what comes back is not masked: Codex calls no hook for it.
- **A rule about commands sees the command, not what it starts.** `make release`, a script or an MCP tool that pushes gets past `git push`. So does a function of your shell; aliases are followed.
- **MCP tools are not checked before they run.** The hooks judge the hosts' own tools. A secret an MCP server reads, such as a filesystem server reading `.env`, is masked in its output like any other, but nothing refuses the read.
- **Windows** is not checked live yet. Claude Code has no sandbox there, so hooks and masking do the work.

## Keep secrets out of the agent's environment

bulkhead protects files. An exported variable is a different matter: every process started from your shell inherits it, the agent included, and `env` prints it. An `export GITHUB_TOKEN=...` in `~/.zshenv` or `~/.zshrc` is readable by any agent you start from that shell.

Keep such secrets in the macOS Keychain and hand them only to the program that needs them.

**1. Store the secret in the Keychain.** The command asks for the value, so it stays out of your shell history:

```sh
security add-generic-password -s wtf-github -a "$USER" -w
```

`-s` is the name you will look the secret up by. To replace an existing value, add `-U`.

**2. Read it at launch, for that program only.** Put a wrapper function in `~/.zshrc`:

```sh
wtf() {
  WTF_GITHUB_TOKEN="$(security find-generic-password -s wtf-github -w)" \
  wtfutil "$@"
}
```

The variable exists only in the `wtfutil` process. Your shell, Claude Code, Codex and the commands they run never see it.

**3. Remove the old `export`** from `~/.zshenv`, `~/.zshrc` or wherever it was, and open a new terminal.

Check that it is gone: `env | grep -c WTF_GITHUB_TOKEN` prints `0`.

Several secrets for one program go in the same wrapper, one `NAME="$(security find-generic-password -s ... -w)"` line each.

## License

[MIT](LICENSE)
