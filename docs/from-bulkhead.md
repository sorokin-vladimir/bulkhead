# Moving from bulkhead to cippus

[All documentation](README.md) · [Русская версия](ru/from-bulkhead.md)

bulkhead is getting a new name, cippus (say *KIP-us*). Another tool for the same agents already uses the command `bulkhead` and the file `.claude/bulkhead.json`, so the two would get in each other's way in one project. A cippus is a Roman boundary stone: such stones marked the line inside which nobody could carry weapons.

bulkhead 0.6.3 is the last version under the old name. cippus starts with 0.7.0. **Until 0.7.0 is on the [releases page](https://github.com/sorokin-vladimir/bulkhead/releases), there is nothing to do**, and bulkhead keeps protecting as before.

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

5. Check each project with `cippus doctor`.

6. When every project has moved, remove bulkhead:

   ```sh
   brew uninstall bulkhead
   ```

Keep bulkhead until that last step. Its hooks refuse every command when the program is missing, so a project that has not moved yet would stop the agent altogether.

`cippus install` replaces bulkhead's hooks and takes over the rules it wrote and your settings. The plugin with the agent skills changes its name as well: install `cippus@sorokin-skills`, then remove `bulkhead@sorokin-skills`.
