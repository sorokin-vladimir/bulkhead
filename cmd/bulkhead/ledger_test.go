package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSettings(t *testing.T, root, text string) {
	t.Helper()
	p := filepath.Join(root, ".claude/settings.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInstallRemovesRulesTheConfigDropped(t *testing.T) {
	e, root := setup(t)
	writeSettings(t, root, `{"permissions":{"deny":["Bash(rm -rf:*)","Read(/deploy/a.json)"]}}`)
	projectConfig(t, root, "[secrets]\nprotect = [\"deploy/*.json\"]\nreadonly = [\"policy.yml\"]\n")
	if r := call(e, "install", "--host", "claude"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	settings := filepath.Join(root, ".claude/settings.json")
	if s := read(t, settings); !strings.Contains(s, "Edit(/deploy/*.json)") || !strings.Contains(s, "Edit(**/policy.yml)") {
		t.Fatalf("the project's rules are in: %s", s)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/bulkhead.json")), "Edit(**/policy.yml)") {
		t.Fatal("the ledger records what install added")
	}

	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.yml\"]\n")
	r := call(e, "install", "--host", "claude")
	if r.code != 0 || !strings.Contains(r.stdout, "removed") {
		t.Fatalf("install says what it removed: %+v", r)
	}
	s := read(t, settings)
	if strings.Contains(s, "Edit(/deploy/*.json)") || strings.Contains(s, "Read(/deploy/*.json)") {
		t.Errorf("rules the config dropped are gone: %s", s)
	}
	if !strings.Contains(s, "Bash(rm -rf:*)") || !strings.Contains(s, "Read(/deploy/a.json)") || !strings.Contains(s, "Edit(**/policy.yml)") {
		t.Errorf("the person's own rules and current ones stay: %s", s)
	}
}

func TestSessionStartRemovesOldRules(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.yml\"]\n")
	call(e, "install", "--host", "claude")
	projectConfig(t, root, "")
	msg := startSession(t, e, root, "claude", "startup")
	if !strings.Contains(msg, "1 old rule") {
		t.Errorf("got %q", msg)
	}
	if strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "policy.yml") {
		t.Error("the old rule is removed")
	}
	if msg := startSession(t, e, root, "claude", "resume"); msg != "" {
		t.Errorf("up to date: nothing to say, got %q", msg)
	}
}

func TestSessionStartReportsOldRules(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "rules_update = \"report\"\n[secrets]\n")
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.yml\"]\n")
	call(e, "install", "--host", "claude")
	projectConfig(t, root, "")
	msg := startSession(t, e, root, "claude", "startup")
	if !strings.Contains(msg, "1 old rule") || !strings.Contains(msg, "install") {
		t.Errorf("got %q", msg)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "policy.yml") {
		t.Error("report mode changes nothing")
	}
	if r := call(e, "doctor"); !strings.Contains(flat(r.stdout), "no longer in the config") {
		t.Errorf("doctor names the old rule: %s", r.stdout)
	}
}

// A project set up by secret-guard has no ledger. Its rules that match the
// plan become bulkhead's, so a later config change can remove them.
func TestSecretGuardRulesAreAdopted(t *testing.T) {
	e, root := setup(t)
	writeSettings(t, root, `{"permissions":{"deny":["Read(/deploy/*.json)","Edit(/deploy/*.json)","Bash(x)"]},`+
		`"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"exec secret-guard hook --host claude"}]}]}}`)
	projectConfig(t, root, "[secrets]\nprotect = [\"deploy/*.json\"]\n")
	call(e, "install", "--host", "claude")
	projectConfig(t, root, "")
	call(e, "install", "--host", "claude")
	s := read(t, filepath.Join(root, ".claude/settings.json"))
	if strings.Contains(s, "/deploy/*.json") || !strings.Contains(s, "Bash(x)") {
		t.Errorf("adopted rules go, the person's stay: %s", s)
	}
}

// The local file has no hooks of its own: those in the committed file next to
// it tell who wrote its rules. secret-guard kept no ledger, bulkhead always
// has one, so next to bulkhead's hooks an unlisted rule is the person's.
func TestPersonalSecretGuardRulesAreAdopted(t *testing.T) {
	const own = `"Bash(x)"`
	for tool, adopted := range map[string]bool{"secret-guard": true, "bulkhead": false} {
		e, root := setup(t)
		writeSettings(t, root, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"exec `+tool+` hook --host claude"}]}]}}`)
		writeFile(t, root, ".claude/settings.local.json", `{"permissions":{"deny":["`+teleRule+`",`+own+`]}}`)
		globalConfig(t, e, "[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
		if r := call(e, "install", "--host", "claude"); r.code != 0 {
			t.Fatalf("%s: got %+v", tool, r)
		}
		globalConfig(t, e, "[secrets]\n")
		call(e, "install", "--host", "claude")
		s := read(t, filepath.Join(root, ".claude/settings.local.json"))
		if gone := !strings.Contains(s, teleRule); gone != adopted {
			t.Errorf("%s hooks: the dropped rule is gone = %v, want %v: %s", tool, gone, adopted, s)
		}
		if !strings.Contains(s, own) {
			t.Errorf("%s hooks: the person's own rule stays: %s", tool, s)
		}
	}
}

func TestHandWrittenRulesAreNotAdoptedWithoutHooks(t *testing.T) {
	e, root := setup(t)
	writeSettings(t, root, `{"permissions":{"deny":["Read(/deploy/*.json)"]}}`)
	projectConfig(t, root, "[secrets]\nprotect = [\"deploy/*.json\"]\n")
	call(e, "install", "--host", "claude")
	projectConfig(t, root, "")
	call(e, "install", "--host", "claude")
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "Read(/deploy/*.json)") {
		t.Error("a rule written before bulkhead ran stays")
	}
}
