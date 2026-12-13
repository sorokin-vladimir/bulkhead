package install

import (
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/secret-guard/internal/native"
)

func plan() native.Plan {
	return native.Plan{
		Claude: native.Claude{
			Deny:      []string{"Read(**/.env)", "Edit(**/.env)", "Edit(/.sorokin-skills.toml)"},
			Ask:       []string{"mcp__claude-vscode__getTerminalCommands"},
			DenyWrite: []string{"./.sorokin-skills.toml"},
		},
		Codex: []native.Entry{
			{Path: ".env", Access: "deny"},
			{Path: "**/.env", Access: "deny"},
			{Path: ".codex", Access: "read"},
		},
	}
}

func TestClaudeIntoEmptyFile(t *testing.T) {
	out, changed, err := Claude(nil, plan(), Strict)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(out)
	for _, want := range []string{`"Read(**/.env)"`, `"ask": [`, `"mcp__claude-vscode__getTerminalCommands"`, `"enabled": true`, `"allowUnsandboxedCommands": false`, `"denyWrite": [`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
}

func TestClaudeKeepsForeignSettingsAndOrder(t *testing.T) {
	src := `{
  "model": "opus",
  "permissions": {
    "allow": ["Bash(npm test)"],
    "deny": ["Read(./secrets.txt)", "Read(**/.env)"]
  },
  "env": {"FOO": "1"}
}
`
	out, changed, err := Claude([]byte(src), plan(), Strict)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(out)
	if strings.Index(s, `"model"`) > strings.Index(s, `"permissions"`) || strings.Index(s, `"permissions"`) > strings.Index(s, `"env"`) {
		t.Errorf("key order changed:\n%s", s)
	}
	for _, keep := range []string{`"Bash(npm test)"`, `"Read(./secrets.txt)"`, `"FOO": "1"`} {
		if !strings.Contains(s, keep) {
			t.Errorf("lost %s", keep)
		}
	}
	if strings.Count(s, `"Read(**/.env)"`) != 1 {
		t.Errorf("duplicate rule:\n%s", s)
	}
}

func TestClaudeSecondRunChangesNothing(t *testing.T) {
	first, _, err := Claude(nil, plan(), Strict)
	if err != nil {
		t.Fatal(err)
	}
	second, changed, err := Claude(first, plan(), Strict)
	if err != nil || changed || string(second) != string(first) {
		t.Errorf("changed=%v err=%v", changed, err)
	}
}

func TestClaudeStrictTurnsSandboxBackOn(t *testing.T) {
	out, _, err := Claude([]byte(`{"sandbox": {"enabled": false, "allowUnsandboxedCommands": true}}`), plan(), Strict)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"enabled": true`) || !strings.Contains(string(out), `"allowUnsandboxedCommands": false`) {
		t.Errorf("got\n%s", out)
	}
}

func TestClaudeDefaultLeavesTheSandboxAlone(t *testing.T) {
	out, _, err := Claude(nil, plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"Read(**/.env)"`) || strings.Contains(s, "sandbox") {
		t.Errorf("default level writes permission rules only:\n%s", s)
	}
	kept, _, err := Claude([]byte(`{"sandbox": {"enabled": false}}`), plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(kept), `"enabled": false`) {
		t.Errorf("the user's sandbox choice stays:\n%s", kept)
	}
}

func TestCodexSandboxedReadsTheUserMode(t *testing.T) {
	for _, user := range []string{
		"sandbox_mode = \"danger-full-access\"\n",
		"default_permissions = \":danger-full-access\"\n",
	} {
		if Sandboxed([]byte(user)) {
			t.Errorf("%q runs without a sandbox", user)
		}
	}
	for _, user := range []string{"", "sandbox_mode = \"workspace-write\"\n", "model = \"x\"\n"} {
		if !Sandboxed([]byte(user)) {
			t.Errorf("%q runs in the sandbox (Codex default)", user)
		}
	}
}

func TestClaudeRejectsBrokenJSON(t *testing.T) {
	if _, _, err := Claude([]byte(`{"permissions": `), plan(), Default); err == nil {
		t.Error("a broken settings file must not be overwritten")
	}
}

func TestCodexIntoEmptyFile(t *testing.T) {
	out, changed, err := Codex(nil, plan())
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	var cfg map[string]any
	if _, err := toml.Decode(string(out), &cfg); err != nil {
		t.Fatalf("not valid TOML: %v\n%s", err, out)
	}
	if cfg["default_permissions"] != "secret-guard" {
		t.Errorf("got %v", cfg["default_permissions"])
	}
	s := string(out)
	for _, want := range []string{`".env" = "deny"`, `"**/.env" = "deny"`, `".codex" = "read"`, `extends = ":workspace"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
}

func TestCodexKeepsUserContentAndReplacesItsBlock(t *testing.T) {
	user := "model = \"gpt-5\"\n\n[mcp_servers.docs]\ncommand = \"docs-mcp\"\n"
	first, _, err := Codex([]byte(user), plan())
	if err != nil {
		t.Fatal(err)
	}
	p := plan()
	p.Codex = []native.Entry{{Path: "secrets/**", Access: "deny"}}
	second, changed, err := Codex(first, p)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(second)
	if strings.Count(s, blockBegin) != 1 || strings.Contains(s, `".env" = "deny"`) {
		t.Errorf("the old block must be replaced, not kept:\n%s", s)
	}
	if !strings.Contains(s, `model = "gpt-5"`) || !strings.Contains(s, "[mcp_servers.docs]") {
		t.Errorf("lost user content:\n%s", s)
	}
	if !strings.HasPrefix(s, blockBegin) {
		t.Errorf("the block must come first, before any table:\n%s", s)
	}
	var cfg map[string]any
	if _, err := toml.Decode(s, &cfg); err != nil {
		t.Fatalf("not valid TOML: %v", err)
	}
}

func TestCodexSecondRunChangesNothing(t *testing.T) {
	first, _, err := Codex([]byte("model = \"gpt-5\"\n"), plan())
	if err != nil {
		t.Fatal(err)
	}
	second, changed, err := Codex(first, plan())
	if err != nil || changed || string(second) != string(first) {
		t.Errorf("changed=%v err=%v", changed, err)
	}
}

func TestCodexRefusesAConflictingPolicy(t *testing.T) {
	for _, src := range []string{
		"default_permissions = \"mine\"\n",
		"sandbox_mode = \"workspace-write\"\n",
		"[permissions.secret-guard]\nextends = \":read-only\"\n",
	} {
		if _, _, err := Codex([]byte(src), plan()); err == nil {
			t.Errorf("want a conflict error for %q", src)
		}
	}
}

func TestClaudeAddsFailClosedHooks(t *testing.T) {
	out, _, err := Claude(nil, plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	// onFailure blocks in current Claude Code; the wrapper's exit 2 also
	// blocks in older builds, such as the one a VS Code extension bundles.
	for _, want := range []string{`"PreToolUse"`, `"PostToolUse"`, "exec secret-guard hook --host claude", "exit 2", `"onFailure": "block"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
}

func TestClaudeKeepsUserHooksAndReplacesOurs(t *testing.T) {
	src := `{"hooks": {"PreToolUse": [
  {"matcher": "Bash", "hooks": [{"type": "command", "command": "my-linter"}]},
  {"matcher": "Bash", "hooks": [{"type": "command", "command": "secret-guard hook --host claude --old-flag"}]}
]}}`
	out, _, err := Claude([]byte(src), plan(), Default)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "my-linter") {
		t.Error("the user's hook must stay")
	}
	if strings.Contains(s, "--old-flag") || strings.Count(s, "secret-guard hook --host claude") != 3 {
		t.Errorf("our hook entry is replaced, one per event:\n%s", s)
	}
}

func TestCodexHooksFile(t *testing.T) {
	out, changed, err := CodexHooks(nil)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(out)
	for _, want := range []string{`"PreToolUse"`, `"PostToolUse"`, `^(Bash|apply_patch)$`, "secret-guard hook --host codex", "exit 2"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
	again, changed, err := CodexHooks(out)
	if err != nil || changed || string(again) != s {
		t.Errorf("second run changes nothing: changed=%v err=%v", changed, err)
	}
	user := `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "notify"}]}]}}`
	merged, _, err := CodexHooks([]byte(user))
	if err != nil || !strings.Contains(string(merged), "notify") {
		t.Errorf("user hooks stay: %v\n%s", err, merged)
	}
}

func TestCodexTrust(t *testing.T) {
	cfg := []byte("[projects.\"/work/app\"]\ntrust_level = \"trusted\"\n\n[projects.\"/work/other\"]\ntrust_level = \"untrusted\"\n")
	if !Trusted(cfg, "/work/app") {
		t.Error("/work/app is trusted")
	}
	if Trusted(cfg, "/work/other") || Trusted(cfg, "/work/none") || Trusted(nil, "/work/app") {
		t.Error("only an explicit trusted entry counts")
	}
}
