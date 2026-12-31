package install

import (
	"encoding/json"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/native"
)

func TestHooksIncludeSessionStart(t *testing.T) {
	claude, _, err := Claude(nil, plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	codex, _, err := CodexHooks(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"claude": string(claude), "codex": string(codex)} {
		if !strings.Contains(s, `"SessionStart"`) || !strings.Contains(s, "startup|resume") {
			t.Errorf("%s: missing the SessionStart hook in\n%s", name, s)
		}
		if !HooksCurrent([]byte(s), name) {
			t.Errorf("%s: a fresh install is current", name)
		}
	}
	if strings.Count(string(claude), `"onFailure": "block"`) != 2 {
		t.Errorf("a failing SessionStart hook must not block the session:\n%s", claude)
	}
}

func TestHooksWithoutSessionStartAreOutdated(t *testing.T) {
	src := `{"hooks": {
  "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "` + strings.ReplaceAll(claudeCommand, `"`, `\"`) + `"}]}],
  "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "` + strings.ReplaceAll(claudeCommand, `"`, `\"`) + `"}]}]
}}`
	if !HasHooks([]byte(src)) {
		t.Fatal("the project is set up")
	}
	if HooksCurrent([]byte(src), "claude") {
		t.Error("hooks from before SessionStart are outdated")
	}
}

// Unlike a call, a message goes through when bulkhead is gone: the person may
// be asking the agent about just that.
func TestThePromptHookLetsMessagesThroughWithoutBulkhead(t *testing.T) {
	claude, _, err := Claude(nil, plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	codex, _, err := CodexHooks(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"claude": claude, "codex": codex} {
		var v struct {
			Hooks map[string][]struct {
				Matcher *string
				Hooks   []struct{ Command, OnFailure string }
			}
		}
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		groups := v.Hooks["UserPromptSubmit"]
		if len(groups) != 1 || groups[0].Matcher != nil || groups[0].Hooks[0].OnFailure != "" {
			t.Fatalf("%s: got %+v", name, groups)
		}
		command := groups[0].Hooks[0].Command
		if !strings.Contains(command, "exec bulkhead hook --host "+name) {
			t.Errorf("%s: got %s", name, command)
		}
		without := strings.Replace(string(data), "UserPromptSubmit", "Other", 1)
		if HooksCurrent([]byte(without), name) {
			t.Errorf("%s: hooks from before the check of messages are outdated", name)
		}
		if runtime.GOOS == "windows" {
			continue
		}
		cmd := exec.Command("/bin/sh", "-c", command)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.Output()
		var answer map[string]string
		if jsonErr := json.Unmarshal(out, &answer); err != nil || jsonErr != nil || !strings.Contains(answer["systemMessage"], "not checked for secrets") {
			t.Errorf("%s: got %q, %v", name, out, err)
		}
	}
}

// A new version may look at more tools. Hooks that name fewer let the calls of
// the others through, whatever command they run.
func TestHooksForOtherToolsAreOutdated(t *testing.T) {
	claude, _, err := Claude(nil, plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	codex, _, err := CodexHooks(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ host, text, from, to string }{
		{"claude", string(claude), "|Monitor|", "|"},
		{"claude", string(claude), `"matcher": "*"`, `"matcher": "Bash"`},
		{"codex", string(codex), "|apply_patch", ""},
		{"codex", string(codex), `"matcher": ".*"`, `"matcher": "Bash"`},
	} {
		old := strings.Replace(tc.text, tc.from, tc.to, 1)
		if old == tc.text {
			t.Fatalf("%s: no %q in the hooks", tc.host, tc.from)
		}
		if HooksCurrent([]byte(old), tc.host) {
			t.Errorf("%s: hooks with %q for %q count as current", tc.host, tc.to, tc.from)
		}
	}
}

func TestLevelOfReadsTheSandbox(t *testing.T) {
	strict := `{"sandbox": {"enabled": true, "allowUnsandboxedCommands": false}}`
	if LevelOf([]byte(strict)) != Strict {
		t.Error("sandbox on without unsandboxed commands is strict")
	}
	for _, src := range []string{`{}`, `{"sandbox": {"enabled": true}}`, `not json`} {
		if LevelOf([]byte(src)) != Default {
			t.Errorf("%s is the default level", src)
		}
	}
}

func TestMissingClaudeRules(t *testing.T) {
	src := `{"permissions": {"deny": ["Read(**/.env)", "my own rule"]}}`
	missing, err := MissingClaude([]byte(src), plan().Claude)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Edit(**/.env)", "Edit(/.bulkhead.toml)", "mcp__claude-vscode__getTerminalCommands"}
	if !slices.Equal(missing, want) {
		t.Errorf("got %v, want %v", missing, want)
	}
	full, _, _ := Claude([]byte(src), plan(), Default)
	if missing, _ := MissingClaude(full, plan().Claude); len(missing) != 0 {
		t.Errorf("nothing is missing after install: %v", missing)
	}
	if _, err := MissingClaude([]byte("not json"), plan().Claude); err == nil {
		t.Error("broken settings are an error")
	}
}

func TestMissingCodexPaths(t *testing.T) {
	missing, ok, err := MissingCodex([]byte("model = \"x\"\n"), plan())
	if err != nil || ok || missing != nil {
		t.Errorf("no bulkhead profile: got %v %v %v", missing, ok, err)
	}
	full, _, err := Codex(nil, plan())
	if err != nil {
		t.Fatal(err)
	}
	if missing, ok, err := MissingCodex(full, plan()); err != nil || !ok || len(missing) != 0 {
		t.Errorf("after install: %v %v %v", missing, ok, err)
	}
	bigger := plan()
	bigger.Codex = append(bigger.Codex, native.Entry{Path: "policy.toml", Access: "read"})
	if missing, _, _ := MissingCodex(full, bigger); !slices.Equal(missing, []string{"policy.toml"}) {
		t.Errorf("got %v", missing)
	}
}
