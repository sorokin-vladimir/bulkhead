package install

import (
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
