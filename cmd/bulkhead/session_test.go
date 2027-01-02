package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
)

// startSession is sessionMessage without the note about the new name, which
// each new session has.
func startSession(t *testing.T, e env, root, host, source string) string {
	t.Helper()
	parts := strings.Split(sessionMessage(t, e, root, host, source), " | ")
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == renamed }), " | ")
}

// sessionMessage runs the hook on a SessionStart event and returns the message
// for the person, failing when the output carries anything else.
func sessionMessage(t *testing.T, e env, root, host, source string) string {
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
	for _, part := range strings.Split(msg, " | ") {
		if strings.Contains(part, "\n") || len(part) > 140 {
			t.Errorf("one line of short notes: %q", part)
		}
	}
	return msg
}

func globalConfig(t *testing.T, e env, text string) {
	t.Helper()
	p := config.UserPath(e.home)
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
	if err := os.WriteFile(filepath.Join(root, ".bulkhead.toml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSessionStartInstallsMissingRules(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.yml\"]\n")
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
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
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
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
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
	globalConfig(t, e, "[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	before := read(t, filepath.Join(root, ".claude/settings.json"))
	for range 2 {
		msg := startSession(t, e, root, "claude", "startup")
		if !strings.Contains(msg, "bulkhead install --host claude") || !strings.Contains(msg, "1 new rule") {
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
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	if err := os.WriteFile(filepath.Join(root, ".bulkhead.toml"), []byte("rules_update = \"report\"\n[secrets]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := startSession(t, e, root, "claude", "startup"); !strings.Contains(msg, "run bulkhead install") {
		t.Errorf("got %q", msg)
	}
}

func TestSessionStartKeepsTheLevel(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude", "--strict")
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	startSession(t, e, root, "claude", "startup")
	s := read(t, filepath.Join(root, ".claude/settings.json"))
	local := read(t, filepath.Join(root, ".claude/settings.local.json"))
	if !strings.Contains(s, `"enabled": true`) || !strings.Contains(local, `"~/.config/tele/config.yml"`) {
		t.Errorf("strict stays strict and the personal sandbox path goes local:\n%s\n%s", s, local)
	}
}

func TestSessionStartSkipsWhatItShouldNotTouch(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
	if msg := startSession(t, e, root, "claude", "startup"); msg != "" {
		t.Errorf("a project without bulkhead stays as it is: %q", msg)
	}
	if _, err := os.Stat(filepath.Join(root, ".claude/settings.json")); err == nil {
		t.Error("nothing is installed into a project that did not ask for it")
	}
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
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
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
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
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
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
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\nreadonly = [\"mine.toml\"]\n")
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.toml\"]\n")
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
	if !strings.Contains(msg, "/hooks") || !strings.Contains(msg, "bulkhead install --host codex") {
		t.Errorf("changed Codex hooks need the person: %q", msg)
	}
	if read(t, hooks) != old {
		t.Error("hooks.json is not rewritten: Codex would skip the changed hook until trusted")
	}
}

func TestSessionStartCodexDropsPathsTheConfigLost(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nprotect = [\"config/vault.dat\"]\n")
	call(e, "install", "--host", "codex")
	p := filepath.Join(root, ".codex/config.toml")
	if !strings.Contains(read(t, p), "config/vault.dat") {
		t.Fatal("the profile holds the path before the config drops it")
	}
	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
	projectConfig(t, root, "[secrets]\n")
	msg := startSession(t, e, root, "codex", "startup")
	if !strings.Contains(msg, ".codex/config.toml") || !strings.Contains(msg, "1 old path") {
		t.Errorf("got %q", msg)
	}
	if strings.Contains(read(t, p), "config/vault.dat") {
		t.Error("a path the config dropped leaves the profile")
	}
	if msg := startSession(t, e, root, "codex", "resume"); msg != "" {
		t.Errorf("up to date: nothing to say, got %q", msg)
	}
}

func TestCodexPathsTheConfigLostAreReported(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nprotect = [\"config/vault.dat\"]\n")
	call(e, "install", "--host", "codex")
	p := filepath.Join(root, ".codex/config.toml")
	before := read(t, p)
	projectConfig(t, root, "[secrets]\n")
	msg := startSession(t, e, root, "codex", "startup")
	if !strings.Contains(msg, "1 old path") || !strings.Contains(msg, "bulkhead install --host codex") {
		t.Errorf("got %q", msg)
	}
	if read(t, p) != before {
		t.Error("report mode writes nothing")
	}
	r := call(e, "doctor")
	if r.code == 0 || !strings.Contains(flat(r.stdout), "no longer in the config: 1 path of the bulkhead profile in .codex/config.toml config/vault.dat") {
		t.Errorf("doctor names the path: exit %d\n%s", r.code, r.stdout)
	}
	call(e, "install", "--host", "codex")
	if r := call(e, "doctor"); strings.Contains(flat(r.stdout), "no longer in the config") {
		t.Errorf("install clears it:\n%s", r.stdout)
	}
}

// oneBlock turns a Codex config install wrote into the layout of earlier
// builds: one block at the top, whose last table takes in the keys below it.
func oneBlock(t *testing.T, s, below string) string {
	t.Helper()
	const begin, end = "# >>> bulkhead: managed block, edits are overwritten >>>\n", "# <<< bulkhead <<<\n"
	joined := strings.Replace(s, end+"\n"+begin, "\n", 1)
	if joined == s {
		t.Fatalf("no two blocks in a row:\n%s", s)
	}
	return joined + "\n" + below
}

func TestCodexOneBlockLayoutIsRepaired(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "codex")
	p := filepath.Join(root, ".codex/config.toml")
	old := oneBlock(t, read(t, p), "model = \"o4\"\n")
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}

	msg := startSession(t, e, root, "codex", "startup")
	if !strings.Contains(msg, "new layout") || !strings.Contains(msg, "bulkhead install --host codex") {
		t.Errorf("report mode says what to run: %q", msg)
	}
	if read(t, p) != old {
		t.Error("report mode writes nothing")
	}
	if r := call(e, "doctor"); r.code == 0 || !strings.Contains(flat(r.stdout), "your own settings below it") {
		t.Errorf("doctor says what is wrong: exit %d\n%s", r.code, r.stdout)
	}

	globalConfig(t, e, "rules_update = \"install\"\n[secrets]\n")
	if msg := startSession(t, e, root, "codex", "startup"); !strings.Contains(msg, "updated .codex/config.toml") {
		t.Errorf("got %q", msg)
	}
	var cfg struct {
		Model string `toml:"model"`
	}
	if _, err := toml.Decode(read(t, p), &cfg); err != nil || cfg.Model != "o4" {
		t.Errorf("the person's model counts again: %q %v", cfg.Model, err)
	}
	if msg := startSession(t, e, root, "codex", "resume"); msg != "" {
		t.Errorf("up to date: nothing to say, got %q", msg)
	}
	if r := call(e, "doctor"); strings.Contains(flat(r.stdout), "your own settings below it") {
		t.Errorf("repaired:\n%s", r.stdout)
	}
}

func TestCodexEntriesOutsideTheBlockAreNotStale(t *testing.T) {
	e, root := setup(t)
	p := filepath.Join(root, ".codex/config.toml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("model = \"o4\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call(e, "install", "--host", "codex")
	if msg := startSession(t, e, root, "codex", "startup"); msg != "" {
		t.Errorf("the person's own settings are not judged: %q", msg)
	}
	if r := call(e, "doctor"); strings.Contains(flat(r.stdout), "no longer in the config") {
		t.Errorf("the person's own settings are not judged:\n%s", r.stdout)
	}
}
