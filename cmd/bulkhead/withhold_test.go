package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/host"
)

func post(t *testing.T, e env, root, hostName string, output any) result {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"hook_event_name": "PostToolUse", "session_id": "w", "tool_use_id": "c",
		"tool_name": "Bash", "tool_input": map[string]any{"command": "x"}, "tool_response": output, "cwd": root})
	var out, errOut bytes.Buffer
	code := runWithInput([]string{"hook", "--host", hostName}, e, bytes.NewReader(in), &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

// neverAnswers makes the hook miss its deadline. A short deadline alone is not
// enough: on a busy machine the work may be done by the time anyone looks.
func neverAnswers(t *testing.T, e *env) {
	t.Helper()
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	e.deadline = time.Millisecond
	e.answer = func(env, string, host.Event) (string, error) {
		<-end
		return "", nil
	}
}

func TestUnreadableFolderDoesNotTurnMaskingOff(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions do not hide a folder here")
	}
	e, root := setup(t)
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	got := post(t, e, root, "claude", "a hunter2 b")
	if got.code != 0 || !strings.Contains(got.stdout, "a [REDACTED:KEY:API_TOKEN] b") {
		t.Errorf("got %+v", got)
	}
}

func TestOutputThatCannotBeMaskedIsWithheld(t *testing.T) {
	broken := func(t *testing.T, e *env, root string) { projectConfig(t, root, "not toml") }
	for name, breakIt := range map[string]func(*testing.T, *env, string){
		"broken config": broken,
		"no home":       func(_ *testing.T, e *env, _ string) { e.home = "" },
		"no time":       func(t *testing.T, e *env, _ string) { neverAnswers(t, e) },
	} {
		for _, hostName := range []string{"claude", "codex"} {
			t.Run(name+" "+hostName, func(t *testing.T) {
				e, root := setup(t)
				breakIt(t, &e, root)
				got := post(t, e, root, hostName, map[string]any{"stdout": "hunter2", "stderr": "", "interrupted": false})
				if got.code != 0 || strings.Contains(got.stdout+got.stderr, "hunter2") || !strings.Contains(got.stdout, "masking-failed") {
					t.Errorf("got %+v", got)
				}
			})
		}
	}
	// Before a call an error still refuses it.
	e, root := setup(t)
	broken(t, &e, root)
	if got := fire(e, root, "PreToolUse", "c", "Bash", map[string]any{"command": "ls"}, nil); got.code != 2 {
		t.Errorf("got %+v", got)
	}
}

// A replacement of another shape would make Claude Code show the original.
func TestWithheldOutputKeepsItsShape(t *testing.T) {
	const x = host.Withheld
	data, err := host.Claude.Withhold(map[string]any{
		"type":    "text",
		"status":  "secret-value-123",
		"file":    map[string]any{"filePath": "/a", "content": "hunter2", "numLines": 3.0},
		"content": []any{map[string]any{"type": "text", "text": "hunter2"}, "hunter2"},
		"ok":      true, "none": nil, "empty": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		HookSpecificOutput struct{ UpdatedToolOutput any }
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"type":    "text",
		"status":  x,
		"file":    map[string]any{"filePath": x, "content": x, "numLines": 3.0},
		"content": []any{map[string]any{"type": "text", "text": x}, x},
		"ok":      true, "none": nil, "empty": "",
	}
	if !reflect.DeepEqual(got.HookSpecificOutput.UpdatedToolOutput, want) {
		t.Errorf("got %+v", got.HookSpecificOutput.UpdatedToolOutput)
	}
}

func TestGuardedHidesAPanic(t *testing.T) {
	_, err := guarded(time.Minute, func() (string, error) { panic("hunter2") })
	if !errors.Is(err, errPanic) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("got %v", err)
	}
}

func TestDoctorNamesFilesThatAreNotMasked(t *testing.T) {
	e, root := setup(t)
	if out := call(e, "doctor"); strings.Contains(flat(out.stdout), "values not masked") {
		t.Errorf("nothing to report: %s", out.stdout)
	}
	if err := os.WriteFile(filepath.Join(root, "big.pem"), make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := call(e, "doctor"); !strings.Contains(flat(out.stdout), "values not masked in 1 protected file big.pem (too large)") {
		t.Errorf("got %s", out.stdout)
	}
}
