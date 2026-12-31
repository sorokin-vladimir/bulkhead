# Coming from secret-guard

[All documentation](README.md) · [Русская версия](ru/secret-guard.md)

Run `install` in the project, as in [setup.md](setup.md). It replaces secret-guard's hooks and its Codex profile with bulkhead's, and takes over the rules secret-guard wrote, so a later config change can remove them. While `~/.config/bulkhead/config.toml` and `.bulkhead.toml` do not exist yet, it moves the `[secret_guard]` sections of `~/.config/sorokin-skills/config.toml` and `.sorokin-skills.toml` into them; the old files stay as they are. An `allow` or `use_defaults = false` from the old project file is not moved, since a project config may not weaken the protection: `install` prints the line to put into your user config instead. When one of the new files is there first, nothing is written into it: `install` and `doctor` name the rules it lacks, until you add them or remove the old file. `doctor` also names whatever else of secret-guard is left.
