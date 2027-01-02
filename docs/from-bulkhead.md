# Coming from bulkhead

[All documentation](README.md) · [Русская версия](ru/from-bulkhead.md)

Up to 0.6.3 cippus was called bulkhead. Another tool for the same agents already uses the command `bulkhead` and the file `.claude/bulkhead.json`, so the two would get in each other's way in one project. Say *KIP-us*: a cippus is a Roman boundary stone, and such stones marked the line inside which nobody could carry weapons.

cippus starts with 0.7.0. If that is not on the [releases page](https://github.com/sorokin-vladimir/cippus/releases) yet, there is nothing to do, and bulkhead keeps protecting as before.

## The steps

Run them in your own terminal: the hooks do not let an agent change the protection.

1. Install cippus and leave bulkhead where it is:

   ```sh
   brew update
   brew install sorokin-vladimir/tap/cippus
   ```

2. If you set bulkhead up for all your projects, do the same with cippus:

   ```sh
   cippus install --user
   ```

3. In the root of each project that has bulkhead's own files, run this and commit what changed:

   ```sh
   cippus install
   ```

   Everyone who works on the project then needs cippus too, so tell them before you push.

4. In Codex, trust the new hooks in `/hooks`. Until then it ignores them.

5. Check each project with `cippus doctor`. It names what is left of bulkhead.

6. When every project has moved, remove bulkhead and its config:

   ```sh
   brew uninstall bulkhead
   rm -r ~/.config/bulkhead
   ```

Keep bulkhead until that last step. Its hooks refuse every command when the program is missing, so a project that has not moved yet would stop the agent altogether.

The plugin with the agent skills has a new name as well: install `cippus@sorokin-skills`, then remove `bulkhead@sorokin-skills`.

## What install takes over

- **Hooks and rules in the host files.** cippus replaces bulkhead's hooks, its Codex profile and its entry for Antigravity. The list of rules bulkhead wrote, `.claude/bulkhead.json`, becomes `.claude/cippus.json`, so a later change of the config can still remove them. Your own rules and hooks stay.
- **Settings.** `~/.config/bulkhead/config.toml` is copied to `~/.config/cippus/config.toml`, and `.bulkhead.toml` to `.cippus.toml`. This happens once, and only while the new file does not exist. The old files stay; the project's you can delete once `.cippus.toml` is committed.
- **Not the journal.** It starts anew in `~/.local/state/cippus/log`. The old one stays in `~/.local/state/bulkhead`.

## Before a project has moved

The protection holds in between. While there is no new config file, cippus goes by the old one, and `cippus ban` and `cippus protect` write into it, so the rules of such a project still count.

With cippus set up for you and bulkhead still in the project, both judge every call, and the stricter answer wins. Once `cippus install --user` has copied your settings, a change there no longer reaches bulkhead, so do not leave projects like that for long.
