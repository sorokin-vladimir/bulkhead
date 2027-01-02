package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bulkheadFiles are what an install under the old name left, by the names
// they have now.
var bulkheadFiles = []string{
	".claude/settings.json", ".claude/settings.local.json", ".claude/cippus.json", ".claude/cippus.local.json",
	".codex/config.toml", ".codex/hooks.json", ".agents/hooks.json", ".gemini/config/hooks.json", ".cippus.toml", ".config/cippus/config.toml",
}

// asBulkhead turns what cippus wrote under dir into what bulkhead 0.6.3 did:
// the two differ in nothing but the name.
func asBulkhead(t *testing.T, dir string) {
	t.Helper()
	for _, rel := range bulkheadFiles {
		if !exists(dir, rel) {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(rel))
		text := strings.ReplaceAll(read(t, p), "cippus", "bulkhead")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, strings.ReplaceAll(rel, "cippus", "bulkhead"), text)
	}
}

// bulkheadProject is a project bulkhead set up for every host, and for the
// person too. Both configs are bulkhead's.
func bulkheadProject(t *testing.T) (env, string) {
	t.Helper()
	e, root := setup(t)
	e.cwd = root
	writeFile(t, root, ".claude/settings.json", `{"permissions":{"deny":["Bash(rm -rf:*)"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"lint"}]}]}}`)
	writeFile(t, root, ".codex/config.toml", "model = \"o4\"\n")
	writeFile(t, root, ".agents/hooks.json", `{"linter":{"PostToolUse":[]}}`)
	projectConfig(t, root, "[secrets]\nprotect = [\"config/vault.dat\"]\n\n[commands]\ndeny = [\"npm publish\"]\n")
	globalConfig(t, e, "rules_update = \"report\"\n\n[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n\n[commands]\ndeny = [\"git push\"]\n")
	for _, name := range []string{"claude", "codex", "antigravity"} {
		for _, args := range [][]string{{"install", "--host", name}, {"install", "--user", "--host", name}} {
			if r := call(e, args...); r.code != 0 {
				t.Fatalf("%v: got %+v", args, r)
			}
		}
	}
	asBulkhead(t, root)
	asBulkhead(t, e.home)
	hooks := filepath.Join(e.codexHome, "hooks.json")
	if err := os.WriteFile(hooks, []byte(strings.ReplaceAll(read(t, hooks), "cippus", "bulkhead")), 0o644); err != nil {
		t.Fatal(err)
	}
	return e, root
}

// denied runs a command through the hook and tells whether it was refused.
func denied(t *testing.T, e env, root, command string) bool {
	t.Helper()
	r := fire(e, root, "PreToolUse", "c", "Bash", map[string]any{"command": command}, nil)
	if r.code != 0 {
		t.Fatalf("%s: got %+v", command, r)
	}
	return strings.Contains(r.stdout, `"deny"`)
}

func TestRulesOfBulkheadHoldBeforeTheMove(t *testing.T) {
	e, root := bulkheadProject(t)
	for command, want := range map[string]bool{
		"npm publish": true, "git push": true, "cat config/vault.dat": true, "ls": false,
		"echo x > .bulkhead.toml":                   true,
		"echo x > ~/.config/bulkhead/config.toml":   true,
		"echo x > ~/.config/cippus/config.toml":     true,
		"echo '{}' > .claude/bulkhead.json":         true,
		"rm ~/.claude/bulkhead.json .bulkhead.toml": true,
	} {
		if got := denied(t, e, root, command); got != want {
			t.Errorf("%s: refused %v, want %v", command, got, want)
		}
	}
}

// A new file next to the old one would take its place, and with it the rules.
func TestARuleAddedBeforeTheMoveGoesIntoTheFileThatCounts(t *testing.T) {
	e, root := bulkheadProject(t)
	says(t, call(e, "ban", "--project", "terraform apply"), 0, ".bulkhead.toml")
	says(t, call(e, "ban", "--user", "gh release"), 0, "~/.config/bulkhead/config.toml")
	says(t, call(e, "protect", "other.dat"), 0, ".bulkhead.toml")
	if exists(root, ".cippus.toml") || exists(e.home, ".config/cippus/config.toml") {
		t.Error("only install moves the configs")
	}
	for _, command := range []string{"npm publish", "git push", "terraform apply", "gh release create", "cat other.dat"} {
		if !denied(t, e, root, command) {
			t.Errorf("%s passes", command)
		}
	}
}

func TestAProjectIsFoundByTheOldConfig(t *testing.T) {
	e, root := setup(t)
	writeFile(t, root, "src/app/.bulkhead.toml", "[commands]\ndeny = [\"npm publish\"]\n")
	writeFile(t, root, "src/app/web/x.js", "")
	if got := projectRoot(filepath.Join(root, "src", "app", "web")); got != filepath.Join(root, "src", "app") {
		t.Errorf("got %s", got)
	}
	if !denied(t, e, filepath.Join(root, "src", "app"), "npm publish") {
		t.Error("the rule of the old config holds")
	}
}

func TestInstallTakesOverFromBulkhead(t *testing.T) {
	e, root := bulkheadProject(t)
	before := flat(call(e, "doctor").stdout)
	hasAll(t, before, "bulkhead hooks are still in .claude/settings.json", "bulkhead hooks are still in ~/.claude/settings.json",
		"bulkhead is still set up in .codex/", "bulkhead hooks are still in .agents/hooks.json",
		"~/.config/bulkhead/config.toml still counts", ".bulkhead.toml still counts")

	// No host is in use on this computer: what bulkhead set up is enough.
	user := call(e, "install", "--user")
	says(t, user, 0, "copied your settings from ~/.config/bulkhead/config.toml to ~/.config/cippus/config.toml", "~/.claude/bulkhead.json is now ~/.claude/cippus.json")
	r := call(e, "install")
	says(t, r, 0, "copied the project's settings from .bulkhead.toml to .cippus.toml", ".claude/bulkhead.json is now .claude/cippus.json")
	hasAll(t, r.stdout, "installed for Claude Code and Codex and Antigravity")

	for dir, rels := range map[string][]string{
		root:        {".claude/settings.json", ".codex/config.toml", ".codex/hooks.json", ".agents/hooks.json"},
		e.home:      {".claude/settings.json", ".gemini/config/hooks.json"},
		e.codexHome: {"hooks.json"},
	} {
		for _, rel := range rels {
			s := read(t, filepath.Join(dir, filepath.FromSlash(rel)))
			if strings.Contains(s, "bulkhead hook") || strings.Contains(s, "bulkhead:") || strings.Contains(s, `permissions = "bulkhead"`) || !strings.Contains(s, "cippus") {
				t.Errorf("%s is cippus's now: %s", rel, s)
			}
		}
	}
	for _, rel := range []string{".claude/bulkhead.json", ".claude/bulkhead.local.json"} {
		if exists(root, rel) {
			t.Errorf("%s is left", rel)
		}
	}
	if exists(e.home, ".claude/bulkhead.json") {
		t.Error("the ledger of the user level is left")
	}
	if !exists(root, ".bulkhead.toml") || !exists(e.home, ".config/bulkhead/config.toml") {
		t.Error("the old configs stay: bulkhead may still read them")
	}
	settings := read(t, filepath.Join(root, ".claude/settings.json"))
	hasAll(t, settings, "Bash(rm -rf:*)", `"lint"`, "Read(/config/vault.dat)")
	hasAll(t, read(t, filepath.Join(root, ".codex/config.toml")), `model = "o4"`)
	hasAll(t, read(t, filepath.Join(root, ".agents/hooks.json")), "linter")

	for _, command := range []string{"npm publish", "git push", "cat config/vault.dat"} {
		if !denied(t, e, root, command) {
			t.Errorf("%s passes after the move", command)
		}
	}
	after := flat(call(e, "doctor").stdout)
	if strings.Contains(after, "hooks are still") || strings.Contains(after, "still set up") || strings.Contains(after, "still counts") || strings.Contains(after, "fail  ") {
		t.Errorf("nothing is left to move: %s", after)
	}
	hasAll(t, after, ".bulkhead.toml is no longer read", "~/.config/bulkhead/config.toml is no longer read")
	again := call(e, "install")
	if strings.Contains(again.stdout, "copied") || strings.Contains(again.stdout, "wrote") || strings.Contains(again.stdout, "is now") {
		t.Errorf("the move happens once: %s", again.stdout)
	}
}

// The ledger tells bulkhead's rules from the person's own.
func TestRulesBulkheadWroteGoWithTheConfig(t *testing.T) {
	e, root := bulkheadProject(t)
	call(e, "install", "--host", "claude")
	projectConfig(t, root, "")
	globalConfig(t, e, "")
	says(t, call(e, "install", "--host", "claude"), 0, "removed")
	settings, local := read(t, filepath.Join(root, ".claude/settings.json")), read(t, filepath.Join(root, ".claude/settings.local.json"))
	if strings.Contains(settings, "vault.dat") || strings.Contains(local, teleRule) {
		t.Errorf("rules the config dropped are gone: %s\n%s", settings, local)
	}
	hasAll(t, settings, "Bash(rm -rf:*)")
}

// Another tool is called bulkhead too, and keeps its config where the old
// ledger was.
func TestFilesOfTheOtherBulkheadStay(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	const config = `{"guards":{"rm":true}}`
	writeFile(t, root, ".claude/bulkhead.json", config)
	writeFile(t, root, ".codex/hooks.json", `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"bulkhead hook --agent codex"}]}]}}`)
	writeFile(t, root, ".agents/hooks.json", `{"bulkhead":{"PreToolUse":[{"type":"command","command":"bulkhead hook --agent antigravity"}]}}`)
	for _, name := range []string{"claude", "codex", "antigravity"} {
		if r := call(e, "install", "--host", name); r.code != 0 {
			t.Fatalf("%s: got %+v", name, r)
		}
	}
	if got := read(t, filepath.Join(root, ".claude/bulkhead.json")); got != config {
		t.Errorf("its config: got %s", got)
	}
	hasAll(t, read(t, filepath.Join(root, ".codex/hooks.json")), "bulkhead hook --agent codex", "cippus hook")
	hasAll(t, read(t, filepath.Join(root, ".agents/hooks.json")), "bulkhead hook --agent antigravity", "cippus hook")
	if out := flat(call(e, "doctor").stdout); strings.Contains(out, "bulkhead") {
		t.Errorf("nothing of ours is there: %s", out)
	}
}

func TestADryRunMovesNothing(t *testing.T) {
	e, root := bulkheadProject(t)
	if r := call(e, "install", "--dry-run"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	if exists(root, ".cippus.toml") || !exists(root, ".claude/bulkhead.json") || exists(root, ".claude/cippus.json") {
		t.Error("a dry run writes nothing")
	}
}

// bulkhead left a profile while the person used the sandbox; without one they
// would keep a profile no program looks after.
func TestACodexProfileOfBulkheadIsReplacedWithoutASandboxToo(t *testing.T) {
	e, root := bulkheadProject(t)
	if err := os.WriteFile(filepath.Join(e.codexHome, "config.toml"), []byte("sandbox_mode = \"danger-full-access\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call(e, "install", "--host", "codex")
	if s := read(t, filepath.Join(root, ".codex/config.toml")); strings.Contains(s, "bulkhead") && !strings.Contains(s, ".bulkhead.toml") || strings.Contains(s, `"bulkhead"`) {
		t.Errorf("got %s", s)
	}
}
