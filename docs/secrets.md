# Protected files

[All documentation](README.md) · [Русская версия](ru/secrets.md)

One config lists the protected files (`.env`, keys, credentials). From it, bulkhead sets up three layers:

1. **The host's own read ban.** In Claude Code: `permissions.deny` rules for `Read` and `Edit`. In Codex: a permission profile with `deny` paths. These stop the agent's file tools and plain read commands (`cat`, `head`, `grep`, `cp`).
2. **Hooks** check every command before it runs. They parse it as a shell script and refuse what would show a secret: a protected path anywhere in it, including nested `bash -c`, `eval`, `xargs` and `python -c`; environment dumps (`env`, `printenv`); secret managers (`op read`, `security find-generic-password -w`).
3. **Output masking** replaces the values that get through all the same with a stub: see [masking.md](masking.md).

## What is protected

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

The two [configs](config.md) add up. `bulkhead check <path>` tells whether a path is protected and by which rule, and what each module decides about reading and changing it. After changing the config, run `install` again, or let the next session start [bring the rules up to date](setup.md#keeping-the-rules-current).

## Read-only files

Some files the agent should read but never change, such as a tool's config that sets what an agent may do through it. List them under `readonly`:

```toml
[secrets]
readonly = ["~/.config/tele/config.yml"]
```

Patterns work as in `protect`; a whole folder takes `/**`. The lists of the user and the project config add up, and they add to the built-in self-protection, never replace it. `allow` does not apply to them. A path in both `protect` and `readonly` stays protected.

In Claude Code a read-only file gets an `Edit` deny rule, which the sandbox also applies to commands; in Codex, read access in the profile. Codex takes read access only for an exact path or a whole folder, so its profile holds neither globs nor files in subfolders that match by name alone. Read-only paths in your home folder stay out of it too, since they would carry your username. All of these the hook alone holds, and `doctor` names them. `bulkhead check` reports a read-only path and exits 0, since reading it is allowed.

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

The agent can still learn which keys exist: `bulkhead keys .env` prints names without values. Programs that read secrets themselves keep working: `npm test` may load `.env`, and the agent does not see the values.
