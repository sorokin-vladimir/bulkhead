package hook

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

func handle(t *testing.T, host Host, set *rules.Set, event map[string]any) map[string]any {
	t.Helper()
	return handleIn(t, host, set, nil, event)
}

// handleIn answers an event with environ as the agent's environment.
func handleIn(t *testing.T, host Host, set *rules.Set, environ []string, event map[string]any) map[string]any {
	t.Helper()
	event["cwd"] = set.Root()
	in, _ := json.Marshal(event)
	out, err := Handle(host, in, func(cwd string) (Context, error) {
		return Context{Cwd: cwd, Home: t.TempDir(), Set: set, Environ: environ}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		return nil
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("output is not JSON: %s", out)
	}
	return v
}

func decision(v map[string]any) (string, string) {
	hso, _ := v["hookSpecificOutput"].(map[string]any)
	d, _ := hso["permissionDecision"].(string)
	r, _ := hso["permissionDecisionReason"].(string)
	return d, r
}

func TestPreDeniesBashRead(t *testing.T) {
	set, _ := maskProject(t)
	for _, host := range []Host{Claude, Codex} {
		v := handle(t, host, set, map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "Bash",
			"tool_input": map[string]any{"command": "bash -c 'cat .env'"},
		})
		if d, _ := decision(v); d != "deny" {
			t.Errorf("host %v: got %v", host, v)
		}
	}
}

func TestPreAllowsHarmlessCallsSilently(t *testing.T) {
	set, _ := maskProject(t)
	if v := handle(t, Claude, set, map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Bash",
		"tool_input": map[string]any{"command": "go test ./..."},
	}); v != nil {
		t.Errorf("an allowed call prints nothing, got %v", v)
	}
}

func TestPreDeniesFileTools(t *testing.T) {
	set, root := maskProject(t)
	env, pem := filepath.Join(root, ".env"), filepath.Join(root, "keys", "deploy.pem")
	for _, tc := range []map[string]any{
		{"tool_name": "Read", "tool_input": map[string]any{"file_path": env}},
		{"tool_name": "Grep", "tool_input": map[string]any{"pattern": "TOKEN", "path": env}},
		{"tool_name": "Edit", "tool_input": map[string]any{"file_path": env, "old_string": "a", "new_string": "b"}},
		{"tool_name": "Write", "tool_input": map[string]any{"file_path": pem, "content": "x"}},
	} {
		tc["hook_event_name"] = "PreToolUse"
		if d, _ := decision(handle(t, Claude, set, tc)); d != "deny" {
			t.Errorf("%v should be denied", tc["tool_name"])
		}
	}
}

func TestPreDeniesCodexPatchOnProtectedFile(t *testing.T) {
	set, _ := maskProject(t)
	patch := "*** Begin Patch\n*** Update File: .env\n@@\n-A=1\n+A=2\n*** End Patch\n"
	v := handle(t, Codex, set, map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "apply_patch",
		"tool_input": map[string]any{"command": patch},
	})
	if d, _ := decision(v); d != "deny" {
		t.Errorf("got %v", v)
	}
}

func TestPreDeniesEditsOfReadonlyFiles(t *testing.T) {
	set, root := maskProject(t)
	settings := filepath.Join(root, ".claude", "settings.json")
	for _, tc := range []map[string]any{
		{"tool_name": "Edit", "tool_input": map[string]any{"file_path": settings, "old_string": "a", "new_string": "b"}},
		{"tool_name": "Write", "tool_input": map[string]any{"file_path": settings, "content": "{}"}},
		{"tool_name": "apply_patch", "tool_input": map[string]any{"command": "*** Begin Patch\n*** Delete File: .sorokin-skills.toml\n*** End Patch\n"}},
	} {
		tc["hook_event_name"] = "PreToolUse"
		if d, _ := decision(handle(t, Codex, set, tc)); d != "deny" {
			t.Errorf("%v should be denied", tc["tool_name"])
		}
	}
	v := handle(t, Claude, set, map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Read",
		"tool_input": map[string]any{"file_path": settings},
	})
	if v != nil {
		t.Errorf("reading a read-only file passes, got %v", v)
	}
}

func TestPreAnswersKeysFromOutsideTheSandbox(t *testing.T) {
	set, _ := maskProject(t)
	for _, cmd := range []string{"secret-guard keys .env", "secret-guard.exe keys .env"} {
		v := handle(t, Claude, set, map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "Bash",
			"tool_input": map[string]any{"command": cmd},
		})
		d, reason := decision(v)
		if d != "deny" || !strings.Contains(reason, "API_TOKEN") || !strings.Contains(reason, "set") {
			t.Fatalf("%s: got %v", cmd, v)
		}
		if strings.Contains(reason, "tok-7f3a9c11") {
			t.Fatal("keys must never show values")
		}
	}
}

func TestPostMasksClaudeOutputInPlace(t *testing.T) {
	set, _ := maskProject(t)
	v := handle(t, Claude, set, map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Bash",
		"tool_input":    map[string]any{"command": "python3 -c 'print(1)'"},
		"tool_response": map[string]any{"stdout": "token=tok-7f3a9c11\n", "stderr": "", "interrupted": false, "isImage": false},
	})
	hso, _ := v["hookSpecificOutput"].(map[string]any)
	updated, _ := hso["updatedToolOutput"].(map[string]any)
	if updated["stdout"] != "token=[REDACTED:API_TOKEN]\n" || updated["isImage"] != false {
		t.Errorf("got %v", v)
	}
}

func TestPostMasksCodexOutputByReplacingTheResult(t *testing.T) {
	set, _ := maskProject(t)
	v := handle(t, Codex, set, map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Bash",
		"tool_input":    map[string]any{"command": "echo"},
		"tool_response": "token=tok-7f3a9c11\n",
	})
	reason, _ := v["reason"].(string)
	if v["decision"] != "block" || strings.Contains(reason, "tok-7f3a9c11") || !strings.Contains(reason, "[REDACTED:API_TOKEN]") {
		t.Errorf("got %v", v)
	}
}

// A token exported in ~/.zshenv is in no protected file, but the agent and the
// hook inherit it, so its value is known and masked wherever it shows up.
func TestPostMasksSecretEnvironmentValues(t *testing.T) {
	set, _ := maskProject(t)
	environ := []string{"WTF_GITHUB_TOKEN=github_pat_11ABCDEF", "PATH=/usr/bin:/bin", "SHORT_TOKEN=abc"}
	v := handleIn(t, Claude, set, environ, map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Read",
		"tool_input":    map[string]any{"file_path": "/home/u/.zshenv"},
		"tool_response": `export WTF_GITHUB_TOKEN="github_pat_11ABCDEF"` + "\nexport PATH=/usr/bin:/bin\nSHORT_TOKEN=abc\n",
	})
	hso, _ := v["hookSpecificOutput"].(map[string]any)
	want := `export WTF_GITHUB_TOKEN="[REDACTED:WTF_GITHUB_TOKEN]"` + "\nexport PATH=/usr/bin:/bin\nSHORT_TOKEN=abc\n"
	if hso["updatedToolOutput"] != want {
		t.Errorf("got %v", v)
	}
}

func TestEnvSecretsTakeSecretNamesOnly(t *testing.T) {
	got := EnvSecrets([]string{"GITHUB_TOKEN=ghp_123456", "DB_PASSWORD=hunter22", "PATH=/usr/bin", "HOME=/home/u", "API_KEY=x", "MALFORMED"})
	names := map[string]string{}
	for _, s := range got {
		names[s.Name] = s.Value
	}
	if len(names) != 2 || names["GITHUB_TOKEN"] != "ghp_123456" || names["DB_PASSWORD"] != "hunter22" {
		t.Errorf("got %v", got)
	}
}

func TestPostWithoutSecretsPrintsNothing(t *testing.T) {
	set, _ := maskProject(t)
	if v := handle(t, Claude, set, map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Bash",
		"tool_response": map[string]any{"stdout": "ok\n"},
	}); v != nil {
		t.Errorf("got %v", v)
	}
}
