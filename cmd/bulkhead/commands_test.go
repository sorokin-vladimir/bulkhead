package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
)

func writeUserConfig(t *testing.T, e env, text string) {
	t.Helper()
	path := config.UserPath(e.home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// runs is what the hook of a host answers to a command, and why.
func runs(t *testing.T, e env, root, hostName, cmd string) (decision, reason string) {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": cmd,
		"tool_name": "Bash", "tool_input": map[string]any{"command": cmd}, "cwd": root})
	var out, errOut bytes.Buffer
	if code := runWithInput([]string{"hook", "--host", hostName}, e, bytes.NewReader(in), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if out.Len() == 0 {
		return "", ""
	}
	var v struct {
		Hook struct {
			Decision string `json:"permissionDecision"`
			Reason   string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v.Hook.Decision, v.Hook.Reason
}

const pushRules = "[commands]\ndeny = [\"git push\"]\nask = [\"gh pr merge\"]\n"

func TestTheHookHoldsTheRulesAboutCommands(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules)
	for _, hostName := range []string{"claude", "codex"} {
		if d, reason := runs(t, e, root, hostName, "cd src && git push"); d != "deny" || !strings.Contains(reason, "the user's own rule") {
			t.Errorf("%s: got %q %q", hostName, d, reason)
		}
		if d, _ := runs(t, e, root, hostName, "git status"); d != "" {
			t.Errorf("%s: got %q for a command no rule names", hostName, d)
		}
	}
	if d, reason := runs(t, e, root, "claude", "gh pr merge 5"); d != "ask" || !strings.Contains(reason, "needs your approval") {
		t.Errorf("claude: got %q %q", d, reason)
	}
	// Codex hooks cannot ask.
	if d, reason := runs(t, e, root, "codex", "gh pr merge 5"); d != "deny" || !strings.Contains(reason, "Do not look for another way") {
		t.Errorf("codex: got %q %q", d, reason)
	}
	if out := call(e, "log"); !strings.Contains(out.stdout, "commands/git push") {
		t.Errorf("the journal names the rule: %+v", out)
	}
}

// Every tool of Claude Code that takes a shell command has to reach the hook
// and be judged as one.
func TestEveryToolThatRunsACommandIsJudged(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules)
	if r := call(e, "install", "--host", "claude"); r.code != 0 {
		t.Fatalf("install: %+v", r)
	}
	data, err := os.ReadFile(filepath.Join(root, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Hooks struct {
			PreToolUse []struct {
				Matcher string `json:"matcher"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &settings); err != nil || len(settings.Hooks.PreToolUse) != 1 {
		t.Fatalf("%v: %s", err, data)
	}
	matcher := regexp.MustCompile("^(?:" + settings.Hooks.PreToolUse[0].Matcher + ")$")
	for _, tool := range []string{"Bash", "PowerShell", "Monitor"} {
		if !matcher.MatchString(tool) {
			t.Errorf("%s does not reach the hook", tool)
		}
		for _, cmd := range []string{"cat .env", "while true; do git push; sleep 60; done"} {
			if d := preDecision(t, e, root, tool, map[string]any{"command": cmd}); d != "deny" {
				t.Errorf("%s %q: got %s", tool, cmd, d)
			}
		}
	}
	// A Monitor may also listen to a socket, without any command.
	if d := preDecision(t, e, root, "Monitor", map[string]any{"ws": map[string]any{"url": "wss://example.com"}}); d != "allow" {
		t.Errorf("got %s", d)
	}
}

func TestTheModuleOfCommandsCanBeTurnedOff(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules+"enabled = false\n")
	if d, _ := runs(t, e, root, "claude", "git push"); d != "" {
		t.Errorf("got %q", d)
	}
	// It takes nothing from the other module, and that one nothing from it.
	if d, _ := runs(t, e, root, "claude", "cat .env"); d != "deny" {
		t.Errorf("secrets: got %q", d)
	}
	writeUserConfig(t, e, "[secrets]\nenabled = false\n\n"+pushRules)
	if d, _ := runs(t, e, root, "claude", "git push"); d != "deny" {
		t.Errorf("commands without secrets: got %q", d)
	}
}

func TestAProjectAddsRulesButLiftsNone(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules)
	projectConfig(t, root, "[commands]\ndeny = [\"npm publish\"]\nallow = [\"git push\"]\nenabled = false\n")
	if d, _ := runs(t, e, root, "claude", "git push"); d != "deny" {
		t.Errorf("git push: got %q", d)
	}
	if d, reason := runs(t, e, root, "claude", "npm publish"); d != "deny" || !strings.Contains(reason, "a rule of this project") {
		t.Errorf("npm publish: got %q %q", d, reason)
	}
	writeUserConfig(t, e, pushRules+"allow = [\"npm publish\"]\n")
	if d, _ := runs(t, e, root, "claude", "npm publish"); d != "" {
		t.Errorf("the user lifts a rule of the project: got %q", d)
	}
}

func TestCheckShowsWhatEachModuleDecides(t *testing.T) {
	e, _ := setup(t)
	writeUserConfig(t, e, pushRules)
	r := call(e, "check", "--", "git", "push", "origin")
	if r.code != 1 || !strings.Contains(r.stdout, "secrets: allow\n") || !strings.Contains(r.stdout, "commands: deny by rule \"git push\"") {
		t.Errorf("got %+v", r)
	}
	if r := call(e, "check", "--", "git status"); r.code != 0 || r.stdout != "secrets: allow\ncommands: allow\n" {
		t.Errorf("got %+v", r)
	}
}

func TestDeletingForGoodAsksWithoutAnyRule(t *testing.T) {
	e, root := setup(t)
	if d, reason := runs(t, e, root, "claude", `rm -rf "$dir"`); d != "ask" || !strings.Contains(reason, "Allow it?") {
		t.Errorf("claude: got %q %q", d, reason)
	}
	// Codex hooks cannot ask, and what the agent gets is no question.
	if d, reason := runs(t, e, root, "codex", `rm -rf "$dir"`); d != "deny" || strings.Contains(reason, "Allow it?") ||
		!strings.Contains(reason, "what it deletes. Do not look for another way") {
		t.Errorf("codex: got %q %q", d, reason)
	}
	if r := call(e, "check", "--", `rm -rf "$dir"`); !strings.Contains(r.stdout, `commands: ask by rule "rm -r"`) {
		t.Errorf("check: got %+v", r)
	}
	writeUserConfig(t, e, "[commands]\ndestructive = \"off\"\n")
	if d, _ := runs(t, e, root, "claude", `rm -rf "$dir"`); d != "" {
		t.Errorf("turned off: got %q", d)
	}
	projectConfig(t, root, "[commands]\ndestructive = \"ask\"\n")
	if d, _ := runs(t, e, root, "claude", `rm -rf "$dir"`); d != "ask" {
		t.Errorf("turned on by the project: got %q", d)
	}
}

func TestAliasesOfTheShellCountWhereTheHostHasThem(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules)
	dir := filepath.Join(e.home, ".claude", "shell-snapshots")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot-zsh-a.sh"), []byte("# Snapshot file\n# Aliases\nalias -- gp='git push'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, reason := runs(t, e, root, "claude", "gp origin"); d != "deny" || !strings.Contains(reason, "`git push`") {
		t.Errorf("claude: got %q %q", d, reason)
	}
	// Commands of Codex do not see them.
	if d, _ := runs(t, e, root, "codex", "gp origin"); d != "" {
		t.Errorf("codex: got %q", d)
	}
	if r := call(e, "check", "--", "gp"); r.code != 1 {
		t.Errorf("check: got %+v", r)
	}
}

func TestARuleThatCannotWorkStopsTheHook(t *testing.T) {
	e, _ := setup(t)
	writeUserConfig(t, e, "[commands]\ndeny = [\"git push *\"]\n")
	r := call(e, "check", "--", "ls")
	if r.code != 2 || !strings.Contains(r.stderr, `write "git push", it covers any arguments`) {
		t.Errorf("got %+v", r)
	}
}
