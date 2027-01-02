# cippus documentation

[cippus](../README.md) · [Русская версия](ru/README.md)

**Getting started**

- [Install](install.md): every way to get the program, the agent skill, checking a download
- [Set up](setup.md): what `install` writes for each host, all projects at once, `--strict`, updates, VS Code, taking it out
- [Coming from bulkhead](from-bulkhead.md), the name of cippus up to 0.6.3
- [Coming from secret-guard](secret-guard.md)

**What it does**

- [Protected files](secrets.md): the built-in list, `protect` and `unprotect`, read-only files, everything that is refused
- [Output masking](masking.md): the stubs, where the values come from, what to do when too much is masked
- [Rules about commands](commands.md): how a rule is written and what it catches, `ban` and `unban`
- [Limits](limits.md): what gets past it

**Reference**

- [Config](config.md): both files, every setting, and what a project may not do
- [Checking the protection](diagnostics.md): `doctor`, `check` and the journal
- [Secrets in the agent's environment](environment.md): why to keep them out of it, and how
