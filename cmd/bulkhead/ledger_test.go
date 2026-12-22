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
	if r := call(e, "doctor"); !strings.Contains(r.stdout, "no longer in the config") {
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
