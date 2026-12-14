package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/config"
)

// startSession runs the hook on a SessionStart event and returns the message
// for the person, failing when the output carries anything else.
func startSession(t *testing.T, e env, root, host, source string) string {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"hook_event_name": "SessionStart", "source": source, "cwd": root})
	var out, errOut bytes.Buffer
	if code := runWithInput([]string{"hook", "--host", host}, e, bytes.NewReader(in), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if out.Len() == 0 {
		return ""
	}
	var v map[string]any
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatalf("output is not JSON: %s", out.String())
	}
	msg, _ := v["systemMessage"].(string)
	if len(v) != 1 || msg == "" {
		t.Fatalf("only a message for the person, nothing for the model: %s", out.String())
	}
	if strings.Contains(msg, "\n") || len(msg) > 140 {
		t.Errorf("one short line: %q", msg)
	}
	return msg
}

func globalConfig(t *testing.T, e env, text string) {
	t.Helper()
	p := config.GlobalPath(e.home)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

const teleRule = "Edit(~/.config/tele/config.yml)"

func projectConfig(t *testing.T, root, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, ".sorokin-skills.toml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSessionStartInstallsMissingRules(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\n")
	projectConfig(t, root, "[secret_guard]\nreadonly = [\"policy.yml\"]\n")
	msg := startSession(t, e, root, "claude", "startup")
	if !strings.Contains(msg, ".claude/settings.json") || !strings.Contains(msg, "1 new rule") || !strings.Contains(msg, "commit") {
		t.Errorf("got %q", msg)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "Edit(**/policy.yml)") {
		t.Error("the project's rule is written into the committed file")
	}
	if msg := startSession(t, e, root, "claude", "resume"); msg != "" {
		t.Errorf("up to date: nothing to say, got %q", msg)
	}
}

func TestSessionStartPutsPersonalRulesInTheLocalFile(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	msg := startSession(t, e, root, "claude", "startup")
	if !strings.Contains(msg, "settings.local.json") || strings.Contains(msg, "commit") {
		t.Errorf("the local file is not for committing: %q", msg)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.local.json")), teleRule) {
		t.Error("the personal rule is in the local file")
	}
	if strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), teleRule) {
		t.Error("the personal rule stays out of the committed file")
	}
}

func TestSessionStartMovesPersonalRulesOut(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	p := filepath.Join(root, ".claude/settings.json")
	old := strings.Replace(read(t, p), `"deny": [`, `"deny": ["`+teleRule+`", `, 1)
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	msg := startSession(t, e, root, "claude", "startup")
	if !strings.Contains(msg, "moved") {
		t.Errorf("got %q", msg)
	}
	if strings.Contains(read(t, p), teleRule) || !strings.Contains(read(t, filepath.Join(root, ".claude/settings.local.json")), teleRule) {
		t.Error("the rule an earlier version put in the committed file moves to the local one")
	}
}

func TestSessionStartReportsWithoutWriting(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "[secret_guard]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	before := read(t, filepath.Join(root, ".claude/settings.json"))
	for range 2 {
		msg := startSession(t, e, root, "claude", "startup")
		if !strings.Contains(msg, "secret-guard install --host claude") || !strings.Contains(msg, "1 new rule") {
			t.Errorf("report repeats until fixed, got %q", msg)
		}
	}
	if read(t, filepath.Join(root, ".claude/settings.json")) != before {
		t.Error("report mode writes nothing")
	}
}

func TestSessionStartProjectModeWins(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	if err := os.WriteFile(filepath.Join(root, ".sorokin-skills.toml"), []byte("[secret_guard]\nrules_update = \"report\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := startSession(t, e, root, "claude", "startup"); !strings.Contains(msg, "run secret-guard install") {
		t.Errorf("got %q", msg)
	}
}

func TestSessionStartKeepsTheLevel(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude", "--strict")
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	startSession(t, e, root, "claude", "startup")
	s := read(t, filepath.Join(root, ".claude/settings.json"))
	local := read(t, filepath.Join(root, ".claude/settings.local.json"))
	if !strings.Contains(s, `"enabled": true`) || !strings.Contains(local, `"~/.config/tele/config.yml"`) {
		t.Errorf("strict stays strict and the personal sandbox path goes local:\n%s\n%s", s, local)
	}
}

func TestSessionStartSkipsWhatItShouldNotTouch(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\n")
	if msg := startSession(t, e, root, "claude", "startup"); msg != "" {
		t.Errorf("a project without secret-guard stays as it is: %q", msg)
	}
	if _, err := os.Stat(filepath.Join(root, ".claude/settings.json")); err == nil {
		t.Error("nothing is installed into a project that did not ask for it")
	}
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	for _, source := range []string{"clear", "compact", "fork"} {
		if msg := startSession(t, e, root, "claude", source); msg != "" {
			t.Errorf("%s continues a checked session: %q", source, msg)
		}
	}
}

func TestSessionStartUpdatesOutdatedHooks(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	p := filepath.Join(root, ".claude/settings.json")
	old := strings.Replace(read(t, p), `"SessionStart"`, `"Unused"`, 1)
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\n")
	if msg := startSession(t, e, root, "claude", "startup"); !strings.Contains(msg, "hooks") {
		t.Errorf("got %q", msg)
	}
	if !strings.Contains(read(t, p), `"SessionStart"`) {
		t.Error("hooks are brought up to date")
	}
}

func TestSessionStartReportsBrokenSettings(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	p := filepath.Join(root, ".claude/settings.json")
	if err := os.WriteFile(p, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\n")
	if msg := startSession(t, e, root, "claude", "startup"); !strings.Contains(msg, "not valid") {
		t.Errorf("got %q", msg)
	}
	if read(t, p) != "{broken" {
		t.Error("broken settings stay untouched")
	}
}

func TestSessionStartCodexUpdatesTheProfileOnly(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "codex")
	globalConfig(t, e, "[secret_guard]\nrules_update = \"install\"\nreadonly = [\"mine.toml\"]\n")
	projectConfig(t, root, "[secret_guard]\nreadonly = [\"policy.toml\"]\n")
	msg := startSession(t, e, root, "codex", "startup")
	if strings.Contains(read(t, filepath.Join(root, ".codex/config.toml")), "mine.toml") {
		t.Error("a personal rule stays out of the committed Codex profile")
	}
	if !strings.Contains(msg, ".codex/config.toml") || !strings.Contains(msg, "next session") {
		t.Errorf("got %q", msg)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".codex/config.toml")), `"policy.toml" = "read"`) {
		t.Error("the profile is written")
	}

	hooks := filepath.Join(root, ".codex/hooks.json")
	old := strings.Replace(read(t, hooks), `"SessionStart"`, `"Unused"`, 1)
	if err := os.WriteFile(hooks, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	msg = startSession(t, e, root, "codex", "startup")
	if !strings.Contains(msg, "/hooks") || !strings.Contains(msg, "secret-guard install --host codex") {
		t.Errorf("changed Codex hooks need the person: %q", msg)
	}
	if read(t, hooks) != old {
		t.Error("hooks.json is not rewritten: Codex would skip the changed hook until trusted")
	}
}
