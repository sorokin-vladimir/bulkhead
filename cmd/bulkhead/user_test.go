package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exists(root, rel string) bool {
	_, err := os.Stat(filepath.Join(root, rel))
	return err == nil
}

func hasAll(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Errorf("does not hold %q: %s", s, text)
		}
	}
}

func hasNone(t *testing.T, text string, unwanted ...string) {
	t.Helper()
	for _, s := range unwanted {
		if strings.Contains(text, s) {
			t.Errorf("holds %q: %s", s, text)
		}
	}
}

func TestInstallUserSetsUpTheHostsOutsideTheProject(t *testing.T) {
	e, root := setup(t)
	e = withHosts(t, e, "claude", "codex")
	writeFile(t, e.home, ".claude/settings.json", `{"model":"opus","permissions":{"deny":["Bash(rm -rf:*)"]}}`)
	r := call(e, "install", "--user")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	hasAll(t, r.stdout, "wrote ~/.claude/settings.json", "wrote ~/.codex/hooks.json", "/hooks", "installed for Claude Code and Codex")
	hasNone(t, r.stdout, "not trusted")

	s := read(t, filepath.Join(e.home, ".claude/settings.json"))
	hasAll(t, s, `"model": "opus"`, "Bash(rm -rf:*)", "bulkhead hook --host claude",
		"Read(~/**/.env)", "Edit(~/**/.env)", "Read(~/.aws/credentials)", "Edit(~/**/.bulkhead.toml)", "Edit(~/.claude/settings.json)")
	// From the root of a project: in these settings it would mean ~/.claude.
	hasNone(t, s, "(/secrets/**)", "(/.git/hooks/**)", "(/.claude/")

	ledger := read(t, filepath.Join(e.home, ".claude/bulkhead.json"))
	hasAll(t, ledger, "Read(~/**/.env)")
	hasNone(t, ledger, "rm -rf")

	hasAll(t, read(t, filepath.Join(e.home, ".codex/hooks.json")), "bulkhead hook --host codex")
	// A profile would change the sandbox of every project.
	if exists(e.home, ".codex/config.toml") {
		t.Error("no profile in the person's Codex config")
	}
	if exists(root, ".claude") || exists(root, ".codex") {
		t.Error("nothing goes into the project")
	}
}

func TestInstallUserTakesNoRulesFromTheProject(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.yml\"]\n")
	globalConfig(t, e, "[secrets]\nprotect = [\"vault.dat\"]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	call(e, "install", "--user", "--host", "claude")
	s := read(t, filepath.Join(e.home, ".claude/settings.json"))
	hasAll(t, s, "Read(~/**/vault.dat)", teleRule)
	hasNone(t, s, "policy.yml")
}

// The host could not open a file its own rule bans, so where an allow may
// open one the hook alone holds the rule.
func TestInstallUserLeavesRulesWithExceptionsToTheHook(t *testing.T) {
	e, _ := setup(t)
	globalConfig(t, e, "[secrets]\nprotect = [\".env.*\"]\n")
	call(e, "install", "--user", "--host", "claude")
	settings := filepath.Join(e.home, ".claude/settings.json")
	hasAll(t, read(t, settings), "Read(~/**/.env)")
	// It would take in .env.example.
	hasNone(t, read(t, settings), "/.env.*)")

	globalConfig(t, e, "[secrets]\nallow = [\"~/demo/.env\", \"~/.kube/config\"]\n")
	call(e, "install", "--user", "--host", "claude")
	s := read(t, settings)
	hasAll(t, s, "Read(~/.aws/credentials)", "Read(~/.gnupg/**)", "Edit(~/**/.bulkhead.toml)")
	hasNone(t, s, "~/**/.env)", "~/.kube/config")
}

func TestInstallUserLeavesTheSandboxAlone(t *testing.T) {
	e, _ := setup(t)
	if r := call(e, "install", "--user", "--strict", "--host", "claude"); r.code != 2 || !strings.Contains(r.stderr, "--strict") {
		t.Errorf("got %+v", r)
	}
	writeFile(t, e.home, ".claude/settings.json", `{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}`)
	call(e, "install", "--user", "--host", "claude")
	hasNone(t, read(t, filepath.Join(e.home, ".claude/settings.json")), "denyWrite")
}

func TestInstallUserRefusesAnotherClaudeFolder(t *testing.T) {
	e, _ := setup(t)
	e.environ = append(e.environ, "CLAUDE_CONFIG_DIR="+t.TempDir())
	r := call(e, "install", "--user", "--host", "claude")
	if r.code != 2 || !strings.Contains(r.stdout, "CLAUDE_CONFIG_DIR") {
		t.Errorf("Claude Code would not read what install writes: %+v", r)
	}
	if exists(e.home, ".claude/settings.json") {
		t.Error("nothing is written")
	}
}

// In the home folder .claude/settings.json is the person's own, where project
// rules mean something else.
func TestInstallInTheHomeFolderAsksForUser(t *testing.T) {
	e, _ := setup(t)
	e.cwd = e.home
	r := call(e, "install", "--host", "claude")
	if r.code != 2 || !strings.Contains(r.stderr, "install --user") || exists(e.home, ".claude/settings.json") {
		t.Errorf("got %+v", r)
	}
}

func TestSessionStartUpdatesTheUserSettings(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "rules_update = \"install\"\n")
	call(e, "install", "--user", "--host", "claude")
	settings := filepath.Join(e.home, ".claude/settings.json")
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"policy.yml\"]\n")

	msg := startSession(t, e, root, "claude", "startup")
	hasAll(t, msg, "updated ~/.claude/settings.json", "1 new rule")
	hasNone(t, msg, "commit")
	hasAll(t, read(t, settings), "Edit(~/**/policy.yml)")
	if exists(root, ".claude") {
		t.Error("a project without an install of its own stays untouched")
	}
	if msg := startSession(t, e, root, "claude", "resume"); msg != "" {
		t.Errorf("up to date: nothing to say, got %q", msg)
	}

	globalConfig(t, e, "rules_update = \"report\"\n")
	hasAll(t, startSession(t, e, root, "claude", "startup"), "~/.claude/settings.json needs 1 old rule", "bulkhead install --user --host claude")
	hasAll(t, read(t, settings), "policy.yml")
}

// Only the person decides about their own settings.
func TestAProjectDoesNotDecideOnUpdatesOfUserSettings(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--user", "--host", "claude")
	globalConfig(t, e, "[secrets]\nreadonly = [\"policy.yml\"]\n")
	projectConfig(t, root, "rules_update = \"install\"\n")
	hasAll(t, startSession(t, e, root, "claude", "startup"), "needs 1 new rule")
	hasNone(t, read(t, filepath.Join(e.home, ".claude/settings.json")), "policy.yml")
}

func TestSessionStartInTheHomeFolderKeepsProjectRulesOut(t *testing.T) {
	e, _ := setup(t)
	globalConfig(t, e, "rules_update = \"install\"\n")
	call(e, "install", "--user", "--host", "claude")
	before := read(t, filepath.Join(e.home, ".claude/settings.json"))
	if msg := startSession(t, e, e.home, "claude", "startup"); msg != "" {
		t.Errorf("nothing to say, got %q", msg)
	}
	if read(t, filepath.Join(e.home, ".claude/settings.json")) != before {
		t.Error("the user settings are not a project's")
	}
}

func TestProtectUserUpdatesTheUserSettings(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--user", "--host", "claude")
	r := call(e, "protect", "--user", "~/notes/key.txt")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	hasNone(t, r.stdout, "no host is set up")
	hasAll(t, read(t, filepath.Join(e.home, ".claude/settings.json")), "Read(~/notes/key.txt)")
	hasAll(t, call(e, "unprotect", "--user", "~/notes/key.txt").stdout, "&& bulkhead install --user --host claude")
}

func TestDoctorKnowsTheUserInstall(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude", "codex")
	hasAll(t, flat(call(e, "doctor").stdout), "not set up")
	call(e, "install", "--user")
	r := call(e, "doctor")
	hasAll(t, flat(r.stdout), "your user settings", "secrets/**", "no install of its own")
	hasNone(t, flat(r.stdout), "not set up")
	if r.code != 0 {
		t.Errorf("a project without an install of its own is fine: %+v", r)
	}
}

func TestDoctorAdvisesTheLevelThePersonUses(t *testing.T) {
	const forAll, forProject = "bulkhead install --user --host codex", "bulkhead install --host codex"
	e, _ := setup(t)
	e = withHosts(t, e, "claude", "codex")
	call(e, "install", "--host", "claude")
	out := flat(call(e, "doctor").stdout)
	hasAll(t, out, "not set up", forProject)
	hasNone(t, out, forAll)

	call(e, "install", "--user", "--host", "claude")
	out = flat(call(e, "doctor").stdout)
	hasAll(t, out, "not set up", forAll)
	hasNone(t, out, forProject)

	// What is wrong in the project is still put right there.
	call(e, "install", "--host", "codex")
	hasNone(t, flat(call(e, "doctor").stdout), "not set up", forAll)
}

func TestDoctorChecksBothLevels(t *testing.T) {
	e, root := setup(t)
	e = withHosts(t, e, "claude")
	call(e, "install", "--user")
	call(e, "install")
	hasNone(t, flat(call(e, "doctor").stdout), "no install of its own", "fail ")

	settings := filepath.Join(e.home, ".claude/settings.json")
	good := read(t, settings)
	writeFile(t, e.home, ".claude/settings.json", strings.ReplaceAll(good, "exec bulkhead", "exec  bulkhead"))
	r := call(e, "doctor")
	hasAll(t, flat(r.stdout), "hooks are outdated", "bulkhead install --user --host claude")
	if r.code != 1 {
		t.Errorf("got %+v", r)
	}

	writeFile(t, e.home, ".claude/settings.json", good)
	project := filepath.Join(root, ".claude/settings.json")
	writeFile(t, root, ".claude/settings.json", strings.ReplaceAll(read(t, project), "bulkhead hook", "other hook"))
	if r := call(e, "doctor"); r.code != 1 || !strings.Contains(flat(r.stdout), "hooks are missing") {
		t.Errorf("a broken project install is not covered up: %+v", r)
	}
}

func TestDoctorInTheHomeFolder(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude")
	e.cwd = e.home
	hasAll(t, flat(call(e, "doctor").stdout), "not set up", "bulkhead install --user --host claude")
	call(e, "install", "--user")
	if r := call(e, "doctor"); r.code != 0 {
		t.Errorf("got %+v", r)
	}
}
