package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/cippus/internal/journal"
)

func hookEvent(t *testing.T, e env, event map[string]any) {
	t.Helper()
	in, _ := json.Marshal(event)
	var out, errOut bytes.Buffer
	if code := runWithInput([]string{"hook", "--host", "claude"}, e, bytes.NewReader(in), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
}

func TestHookWritesTheJournal(t *testing.T) {
	e, root := setup(t)
	pre := func(id, cmd string) {
		hookEvent(t, e, map[string]any{"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_use_id": id,
			"tool_name": "Bash", "tool_input": map[string]any{"command": cmd}, "cwd": root})
	}
	pre("t1", "ls")
	pre("t2", "go test ./...")
	pre("t3", "cat .env; echo hunter2")
	hookEvent(t, e, map[string]any{"hook_event_name": "PostToolUse", "session_id": "s-1", "tool_use_id": "t1",
		"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "tool_response": "ok", "cwd": root})

	sessions, err := journal.Sessions(journalDir(e))
	if err != nil || len(sessions) != 1 {
		t.Fatalf("one session file: %+v %v", sessions, err)
	}
	if sessions[0].Allowed != 2 || sessions[0].ID != "s-1" || sessions[0].Host != "claude" {
		t.Errorf("got %+v", sessions[0])
	}
	records, _ := journal.Read(sessions[0].Path)
	if len(records) != 1 {
		t.Fatalf("only the denial is recorded, an allowed call that ran is not: %+v", records)
	}
	r := records[0]
	if r.Event != "deny" || r.Module != "secrets" || r.Tool != "Bash" || r.Call != "t3" {
		t.Errorf("got %+v", r)
	}
	if strings.Contains(r.Target, "hunter2") || !strings.Contains(r.Target, "[REDACTED:KEY:.env]") {
		t.Errorf("the command is masked: %q", r.Target)
	}

	out := call(e, "log")
	if out.code != 0 || !strings.Contains(out.stdout, "2 allowed, 0 asked, 1 denied") || !strings.Contains(out.stdout, "deny  secrets/") {
		t.Errorf("got %+v", out)
	}
	if out := call(e, "log", "--list"); !strings.Contains(out.stdout, "s-1") {
		t.Errorf("got %+v", out)
	}
	if out := call(e, "log", "nope"); out.code != 2 {
		t.Errorf("an unknown session is an error: %+v", out)
	}
}

func TestSessionStartRecordsIgnoredEntries(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nallow = [\".env\"]\n")
	startSession(t, e, root, "claude", "startup")
	if out := call(e, "log"); !strings.Contains(out.stdout, "ignored in the project config: secrets.allow") {
		t.Errorf("got %+v", out)
	}
}

func TestLogShowsASessionWithNothingRefused(t *testing.T) {
	e, root := setup(t)
	for _, id := range []string{"t1", "t2"} {
		hookEvent(t, e, map[string]any{"hook_event_name": "PreToolUse", "session_id": "quiet", "tool_use_id": id,
			"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "cwd": root})
	}
	if out := call(e, "log"); out.code != 0 || !strings.Contains(out.stdout, "session quiet") || !strings.Contains(out.stdout, "2 allowed, 0 asked, 0 denied") {
		t.Errorf("got %+v", out)
	}
	if out := call(e, "log", "--list"); !strings.Contains(out.stdout, "quiet  2 allowed") {
		t.Errorf("got %+v", out)
	}
}

func TestEmptyJournal(t *testing.T) {
	e, _ := setup(t)
	if out := call(e, "log"); out.code != 0 || !strings.Contains(out.stdout, "empty") {
		t.Errorf("got %+v", out)
	}
}
