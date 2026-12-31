# Output masking

[All documentation](README.md) · [Русская версия](ru/masking.md)

When any tool output holds a value from a protected file, or the value of an environment variable whose name looks like a secret (`GITHUB_TOKEN`, `DB_PASSWORD`), the agent sees a stub instead, which names the source but not the value. Tokens with a known format are masked wherever they come from: private key blocks, JWTs, and the keys of over 200 services, such as GitHub, GitLab, AWS, Google, OpenAI, Anthropic, Slack and Stripe. Keys that a service means to be public and keys of its test mode stay readable.

| Stub | Where the value comes from |
|---|---|
| `[REDACTED:KEY:DB_PASSWORD]` | stored under this key in a protected file |
| `[REDACTED:HOST:db.example.com]` | the password for this host, from `.netrc`, `.pgpass`, `.git-credentials` or `.npmrc` |
| `[REDACTED:FILE:secrets/token]` | in this protected file, without a key |
| `[REDACTED:ENV:GITHUB_TOKEN]` | the environment variable |
| `[REDACTED:FORMAT:github-token]` | a token recognized by its look |
| `[REDACTED:NAME:DB_PASSWORD]` | a value bulkhead does not know, but the name next to it says what it is |

When masking itself fails, on a broken config for example, or takes over a minute, the agent gets `[REDACTED:ERROR:masking-failed]` in place of the whole output. `bulkhead doctor` shows what is wrong, and names protected files it could not take values from.

Masking reads dotenv, JSON, YAML, TOML and INI files and the four credential files above. In a file of another format it takes for a secret what looks like one: pieces of 12 or more characters with both letters and digits, except paths and file names. Of a YAML file with a mistake in it the `key: value` lines still count, and the rest is searched in the same way. It finds a value also as JSON or a URL would show it.

Protected files outside the project count too: credentials in your home folder, SSH keys in `~/.ssh`, and whatever your own `~/` and absolute patterns cover. In the configs of `aws`, `kubectl`, `docker`, `gh` and PyPI only the credentials are masked, so your login or a cluster name stays readable.

## Secrets known by their name

A password has no format of its own. In the output of commands and MCP tools bulkhead goes by what stands next to it: `DB_PASSWORD=...`, `"client_secret": "..."`, `--password ...`, the password in `postgres://app:...@db`, an `Authorization` header, a session cookie, every value of a Kubernetes Secret. Variables, placeholders, file paths and plain words such as `required` stay readable.

`mask_names` under `[secrets]` says where this applies:

- `"output"`, the default: commands and MCP tools, but not the agent's file tools. Code is full of such names, and the agent writes back what it reads;
- `"all"`: in what the file tools show too;
- `"off"`: nowhere.

The project's config may only widen it. Known values and token formats are masked everywhere, whatever this setting says.

## Messages to the agent

A token pasted into a message would reach the agent like any other text. No host lets a hook change a message, so bulkhead holds back one with a secret in it and tells you the line and which secret it is. Take the value out and send it again.

It looks for less than masking does, since there is no way around a refusal:

- token formats;
- values from protected files and the environment that are surely secret: stored under a name such as `API_TOKEN`, a password for a host or inside a URL, a private key, or a value that looks random in a file without key names. `APP_NAME=orders-service` from your `.env` does not hold a message back;
- not a password known only by the name next to it.

Claude Code also hands the agent messages nobody typed: the lines of a Monitor, reports of subagents. They are held back in the same way. The agent does not hear of it, only you do. If it waits for a Monitor, ask it to read the output file, where the value is masked.

When the check itself fails, on a broken config for example, the message goes through and you see a warning: you may be asking the agent for help with just that. Its tools stay refused until bulkhead works again. In Antigravity there is no place for that warning.

To turn the check off, set `prompts = "off"` under `[secrets]` in your user config. A project's config may only turn it on, with `"block"`.

## Text that only looks like a token

When a stub such as `[REDACTED:FORMAT:twilio-key]` hides something that is no secret, turn that format off in your user config with the name from the stub:

```toml
[secrets]
ignore_formats = ["twilio-key"]
```

Values bulkhead knows, from a protected file or the environment, stay masked whatever they look like. `doctor` names an entry that no format has. In the project's config the setting has no effect, since it weakens the protection.

## Failed commands in Claude Code

Claude Code does not let a hook replace the output of a failed command, so a failing test that prints a secret would show it. bulkhead therefore makes such a command end as a successful one, with its real result as the last line:

```
[bulkhead: the command failed with exit code 1]
```

The command itself and your permission rules for it stay as they are. The price:

- Claude Code shows the call as successful;
- your own `PostToolUseFailure` hooks do not run for Bash;
- a background command that fails is reported as finished with code 0, and the real code is in its output.

If that gets in your way, set `mask_failed = false` under `[secrets]` in your user config: the output of failed commands then reaches the agent unmasked. It takes effect from the next session.

## Documentation next to secrets

A document such as `secrets/README.md` is protected like any file in `secrets/`, so the agent cannot read it. Its text is mostly examples, though, so bulkhead does not look for values in it: an example token would get masked in every test that uses it. Documents are `*.md`, `*.markdown`, `*.rst` and `*.adoc`.

If you keep real passwords in such notes, set `mask_docs = true` under `[secrets]`. Either config may turn it on, and the project's cannot turn yours off. A document that `protect` names by its exact path is always searched for values.
