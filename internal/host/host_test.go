package host

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// maskProject is a project with a .env, an allowed template and a key, run
// through the secrets module: these tests check the adapters end to end.
func maskProject(t *testing.T) (*rules.Set, string) {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	files := map[string]string{
		".env":            "API_TOKEN=tok-7f3a9c11\nDB_URL=postgres://app:hunter2pass@db/app\nDEBUG=true\nPORT=5432\nEMPTY=\n",
		".env.example":    "API_TOKEN=example-not-secret\n",
		"keys/deploy.pem": "-----BEGIN KEY-----\n",
	}
	for name, text := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), root
}

func handle(t *testing.T, host Host, set *rules.Set, event map[string]any) map[string]any {
	t.Helper()
	return handleIn(t, host, set, nil, event)
}

// handleIn answers an event with environ as the agent's environment.
func handleIn(t *testing.T, host Host, set *rules.Set, environ []string, event map[string]any) map[string]any {
	t.Helper()
	event["cwd"] = set.Root()
	in, _ := json.Marshal(event)
	ev, err := Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Handle(host, ev, environ, func(string) (core.Engine, error) {
		return core.Engine{Modules: []core.Module{secrets.New(set, t.TempDir())}}, nil
	}, nil)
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
		{"tool_name": "apply_patch", "tool_input": map[string]any{"command": "*** Begin Patch\n*** Delete File: .bulkhead.toml\n*** End Patch\n"}},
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

func TestPreAnswersKeysItself(t *testing.T) {
	set, _ := maskProject(t)
	for _, cmd := range []string{"bulkhead keys .env", "bulkhead.exe keys .env"} {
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
		// Most sessions have no sandbox at all.
		if strings.Contains(reason, "sandbox") {
			t.Errorf("the answer says how the host is set up: %s", reason)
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
	if updated["stdout"] != "token=[REDACTED:KEY:API_TOKEN]\n" || updated["isImage"] != false {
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
	if v["decision"] != "block" || strings.Contains(reason, "tok-7f3a9c11") || !strings.Contains(reason, "[REDACTED:KEY:API_TOKEN]") {
		t.Errorf("got %v", v)
	}
}

// Every tool that changes a file names its new text in another place.
func TestPreDeniesWritingAStub(t *testing.T) {
	set, _ := maskProject(t)
	const s = "a = \"[REDACTED:KEY:API_TOKEN]\"\n"
	for name, tc := range map[string]struct {
		host  Host
		tool  string
		input map[string]any
	}{
		"Write":        {Claude, "Write", map[string]any{"file_path": "a.py", "content": s}},
		"Edit":         {Claude, "Edit", map[string]any{"file_path": "a.py", "old_string": "a", "new_string": s}},
		"MultiEdit":    {Claude, "MultiEdit", map[string]any{"file_path": "a.py", "edits": []any{map[string]any{"old_string": "a", "new_string": "b"}, map[string]any{"old_string": "a", "new_string": s}}}},
		"NotebookEdit": {Claude, "NotebookEdit", map[string]any{"notebook_path": "a.ipynb", "new_source": s}},
		"apply_patch":  {Codex, "apply_patch", map[string]any{"command": "*** Begin Patch\n*** Update File: a.py\n@@\n-a = 1\n+" + s + "*** End Patch"}},
	} {
		ev := map[string]any{"hook_event_name": "PreToolUse", "tool_name": tc.tool, "tool_input": tc.input}
		if d, reason := decision(handle(t, tc.host, set, ev)); d != "deny" || !strings.Contains(reason, "stub") {
			t.Errorf("%s: got %q %q", name, d, reason)
		}
	}
	// What a patch takes out or shows around the change is not written.
	ev := map[string]any{"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": map[string]any{
		"command": "*** Begin Patch\n*** Update File: a.py\n@@\n " + s + "-" + s + "+b = 1\n*** End Patch"}}
	if d, reason := decision(handle(t, Codex, set, ev)); d != "" {
		t.Errorf("got %q %q", d, reason)
	}
}

// Codex cuts the middle out of a long output before its hooks get it, so half
// a value may stand at the gap.
func TestPostMasksWhatCodexCutInHalf(t *testing.T) {
	set, _ := maskProject(t)
	for _, mark := range []string{"…8000 tokens truncated…", "…12 chars truncated…"} {
		v := handle(t, Codex, set, map[string]any{
			"hook_event_name": "PostToolUse", "tool_name": "Bash",
			"tool_input":    map[string]any{"command": "echo"},
			"tool_response": "Warning: truncated output (original token count: 18000)\n\ntoken=tok-7f3a" + mark + "9c11 end\n",
		})
		reason, _ := v["reason"].(string)
		if !strings.Contains(reason, "\ntoken=[REDACTED:KEY:API_TOKEN]"+mark+"[REDACTED:KEY:API_TOKEN] end\n") {
			t.Errorf("got %v", v)
		}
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
	want := `export WTF_GITHUB_TOKEN="[REDACTED:ENV:WTF_GITHUB_TOKEN]"` + "\nexport PATH=/usr/bin:/bin\nSHORT_TOKEN=abc\n"
	if hso["updatedToolOutput"] != want {
		t.Errorf("got %v", v)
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
