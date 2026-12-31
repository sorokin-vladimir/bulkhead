package main

import (
	"fmt"
	"slices"
	"strings"
)

// command is one entry of the help.
type command struct {
	name     string
	group    string
	synopsis string
	summary  string
	details  string
}

// Help groups, in the order the overview lists them.
const (
	groupProject = "Set up a project"
	groupFiles   = "Choose what is protected"
	groupRules   = "Choose which commands may run"
	groupCheck   = "Check"
	groupOther   = "Other"
)

var commands = []command{
	{
		name: "install", group: groupProject,
		synopsis: "install [--user] [--host NAME] [--strict] [--dry-run] [--rules-update install|report]",
		summary:  "write the hosts' own rules and hooks into this project",
		details: `Writes the hosts' own rules and bulkhead's hooks into the project:
.claude/settings.json (and .claude/settings.local.json for rules from your
user config) for Claude Code, .codex/config.toml and .codex/hooks.json for
Codex, .agents/hooks.json for Antigravity. Your own entries stay. Next to
the Claude Code settings it keeps
.claude/bulkhead.json, the entries it added, so a rule the config no longer
yields is removed.

Without --host it sets up every host you use, which it knows by ~/.claude,
~/.codex (or $CODEX_HOME) and ~/.gemini/antigravity-cli, and every host the
project already has hooks for.
When one of them fails, the others are set up anyway and the exit code is 2.

With --user it writes into your own host settings instead, which hold in every
project: hooks and the rules that mean the same everywhere for Claude Code,
hooks only for the others.

  --user          set up all your projects at once; not with --strict
  --host          claude, codex or antigravity: set up this host only, found
                  on this computer or not
  --strict       also turn the host's sandbox on; changes how the agent works
  --dry-run       show what would be written, write nothing
  --rules-update  install: a session start writes missing rules and removes
                  old ones; report: it only says what to run. Asked once on a
                  terminal and saved in your user config

Examples:
  bulkhead install
  bulkhead install --user
  bulkhead install --host codex --strict`,
	},
	{
		name: "uninstall", group: groupProject,
		synopsis: "uninstall [--user] [--host NAME]",
		summary:  "print the command that takes bulkhead out",
		details: `Changes nothing itself. It prints a command that shows and makes the change,
for you to run in your own terminal: it takes the hooks and the rules install
added out of this project's host files. Your own entries, your config and the
journal stay. Rules that were there before install stay as well; when some are
the same as bulkhead's own, it says how many and in which file.

The agent may run uninstall and pass the command on to you. The hook does not
let it run the command.

  --user  take it out of your own host settings, where install --user put it
  --host  this host only

Examples:
  bulkhead uninstall
  bulkhead uninstall --user --host codex`,
	},
	{
		name: "protect", group: groupFiles,
		synopsis: "protect [--readonly] [--user] <path>",
		summary:  "add a path or glob to the config and update the hosts",
		details: `Adds the path to the project config, .bulkhead.toml, shows the rule that
covers it now and updates the hosts already set up in the project. A path
inside the project is stored relative to its root; a file at the root, with
no slash, is protected by that name at any depth. A glob is stored as given.
When an allow would open the path all the same, nothing is written and the
exit code is 1.

  --readonly  the agent may read the file but not change it
  --user      write to your user config, for every project; the path then
              names this one file

Examples:
  bulkhead protect config/vault.dat
  bulkhead protect --readonly deploy/policy.yml
  bulkhead protect 'secrets/**'`,
	},
	{
		name: "unprotect", group: groupFiles,
		synopsis: "unprotect [--user] <path>",
		summary:  "print the command that opens a protected path",
		details: `Changes nothing itself. It prints a command that shows and makes the change,
for you to run in your own terminal: it takes the line for the path out of the
project config (--user: out of your user config) and updates the hosts. A file
protected by the built-in list or by a wider glob has no line of its own; for
it the command adds an allow to your user config.

The agent may run unprotect and pass the command on to you. The hook does not
let it run the command.

Examples:
  bulkhead unprotect config/vault.dat
  bulkhead unprotect .env.ci`,
	},
	{
		name: "ban", group: groupRules,
		synopsis: "ban [--ask] [--project] \"<command>\"",
		summary:  "add a rule about a command to the config",
		details: `Adds the command to deny under [commands] in your user config, so the rule
holds in every project. protect does it the other way round: a path belongs to
a project, a rule about commands to you.

Write the command in quotes, as one argument. The rule covers any further
arguments and any way to write the command, but not another command that does
the same: a long option does not cover its short form.

A rule under ask moves to deny. Nothing is written and the exit code is 1 when
an allow wins over the whole rule, when the rules about commands are turned
off, and for --ask on a banned command: ban only tightens, so take the ban out
with unban first.

  --ask      ask you each time instead of refusing
  --project  write to the project config, .bulkhead.toml, for everyone who
             works on the project
  --user     write to your user config, as without it

Examples:
  bulkhead ban "git push"
  bulkhead ban --ask "gh pr merge"
  bulkhead ban --project "npm publish"`,
	},
	{
		name: "unban", group: groupRules,
		synopsis: "unban [--project] \"<command>\"",
		summary:  "print the command that lets a banned command run",
		details: `Changes nothing itself. It prints a command that shows and makes the change,
for you to run in your own terminal: it takes the rule out of deny and ask in
your user config. When only a wider rule or one of the project covers the
command, it adds an allow to your user config instead.

The agent may run unban and pass the command on to you. The hook does not let
it run the command.

  --project  take the rule out of the project config, for everyone. An allow
             has no effect there, so for a wider rule the exit code is 1
  --user     look in your user config first, as without it

Examples:
  bulkhead unban "git push"
  bulkhead unban "git stash list"
  bulkhead unban --project "npm publish"`,
	},
	{
		name: "check", group: groupCheck,
		synopsis: "check <path>... | check -- <command>",
		summary:  "tell what the protection would do with a path or a command",
		details: `With paths: tells for each whether it is protected or read-only, and by
which rule, then what each enabled module decides about reading and changing
it. With -- and a command: shows what each module decides about running it.
Both as the hook would.

Exit code 1 when a path may not be read or a module refuses the command. A
read-only path exits 0.

Examples:
  bulkhead check .env config/vault.dat
  bulkhead check -- cat .env`,
	},
	{
		name: "keys", group: groupCheck,
		synopsis: "keys <file>",
		summary:  "list the key names in a secrets file, without values",
		details: `Prints the key names of a dotenv, JSON, YAML, TOML or INI file and whether
each has a value; for .netrc and the like, the hosts. Values are never shown.
Inside a sandbox the agent's own call is answered by the hook from outside it.

Example:
  bulkhead keys .env`,
	},
	{
		name: "doctor", group: groupCheck,
		synopsis: "doctor",
		summary:  "check that the protection is in place and works",
		details: `Checks the hosts' rules and hooks against the config, entries of the project
config that had no effect, files committed or not, files that look like
secrets but no rule covers, and secret-looking environment variables.

Exit code 1 when a check fails, so it can gate CI.`,
	},
	{
		name: "log", group: groupCheck,
		synopsis: "log [--list] [--verbose] [session]",
		summary:  "show what the protection asked and denied in a session",
		details: `Shows the journal of the latest session: each ask and denial with its
module, rule and reason, whether you allowed an ask, and how many calls went
through. Commands in it have secret values masked. A session id, or the start
of one, picks another session; --list lists them.

The journal keeps one file per session in ~/.local/state/bulkhead/log
($XDG_STATE_HOME when set) for 30 days or up to 50 MB in all; [log] in your
user config changes both.

  --verbose  also show each hook call: how long it took, how many values were
             masked and from which file, and how each protected file was read.
             Recorded only with verbose = true under [log]

Examples:
  bulkhead log
  bulkhead log --list
  bulkhead log --verbose
  bulkhead log 3f2a`,
	},
	{
		name: "hook", group: groupOther,
		synopsis: "hook --host NAME",
		summary:  "answer one hook event from stdin (the host calls it)",
		details: `Reads one hook event as JSON from stdin and prints the answer for the host.
Hosts call it through the hooks install writes. An error is a refusal: exit code
2, or an answer that says so for a host that does not go by the code.`,
	},
	{
		name: "help", group: groupOther,
		synopsis: "help [command]",
		summary:  "show this overview, or the details of one command",
		details:  `Also: bulkhead <command> --help.`,
	},
	{
		name: "docs", group: groupOther,
		synopsis: "docs",
		summary:  "print links to the documentation",
		details:  `Prints links to the README and the main documents.`,
	},
	{
		name: "version", group: groupOther,
		synopsis: "version",
		summary:  "print the version (also -v, --version)",
		details:  `Also: bulkhead -v, bulkhead --version.`,
	},
}

// overview is the help without a command: commands by group, one line each.
func overview() string {
	var b strings.Builder
	b.WriteString("usage: bulkhead <command> [args]\n")
	for _, group := range []string{groupProject, groupFiles, groupRules, groupCheck, groupOther} {
		fmt.Fprintf(&b, "\n%s:\n", group)
		for _, c := range commands {
			if c.group == group {
				fmt.Fprintf(&b, "  %-10s %s\n", c.name, c.summary)
			}
		}
	}
	b.WriteString("\nbulkhead help <command> shows its flags and examples; bulkhead docs links the full guide.\n")
	b.WriteString("exit codes: 0 ok, 1 a check found something (see the command), 2 error\n")
	return b.String()
}

// commandHelp is the details of one command.
func commandHelp(name string) (string, error) {
	i := slices.IndexFunc(commands, func(c command) bool { return c.name == name })
	if i < 0 {
		return "", fmt.Errorf("no command %q; bulkhead help lists them", name)
	}
	c := commands[i]
	return "usage: bulkhead " + c.synopsis + "\n\n" + c.details + "\n", nil
}

// wantsHelp reports a -h or --help among args, before a "--".
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

const repo = "https://github.com/sorokin-vladimir/bulkhead"

// docs lists the documentation links.
func docs() string {
	var b strings.Builder
	fmt.Fprintf(&b, "guide:      %s#readme\n", repo)
	fmt.Fprintf(&b, "in Russian: %s/blob/main/README.ru.md\n\n", repo)
	for _, s := range []struct{ name, file string }{
		{"set up", "setup.md"},
		{"protected files", "secrets.md"},
		{"output masking", "masking.md"},
		{"rules about commands", "commands.md"},
		{"config", "config.md"},
		{"limits", "limits.md"},
		{"secrets in the environment", "environment.md"},
		{"everything", "README.md"},
	} {
		fmt.Fprintf(&b, "%-27s %s/blob/main/docs/%s\n", s.name+":", repo, s.file)
	}
	return b.String()
}
