package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The stubs are put together here, so that this file holds none.
const (
	tokenStub    = "[REDACTED" + ":KEY:API_TOKEN]"
	withheldStub = "[REDACTED" + ":ERROR:masking-failed]"
)

// agy sends one event the way Antigravity does and returns what the hook
// answers, nil when it has nothing to say.
func agy(t *testing.T, e env, root, event string, fields map[string]any) map[string]any {
	t.Helper()
	in := map[string]any{"hookEventName": event, "conversationId": "c-1", "cwd": root, "workspacePaths": []string{root}, "stepIdx": 3}
	for k, v := range fields {
		in[k] = v
	}
	data, _ := json.Marshal(in)
	return agyRaw(t, e, string(data))
}

// agyRaw checks what holds for every answer: the hook ends with 0 and prints
// JSON, since anything else lets the call through.
func agyRaw(t *testing.T, e env, input string) map[string]any {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := runWithInput([]string{"hook", "--host", "antigravity"}, e, strings.NewReader(input), &out, &errOut); code != 0 {
		t.Fatalf("exit %d lets the call through: %s", code, errOut.String())
	}
	var v map[string]any
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatalf("not JSON: %q", out.String())
	}
	if len(v) == 0 {
		return nil
	}
	return v
}

func toolCall(name string, args map[string]any) map[string]any {
	return map[string]any{"toolCall": map[string]any{"id": "t1", "name": name, "args": args}}
}

func TestAntigravityCallsAreJudged(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules)
	in := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
	for _, tc := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"run_command", map[string]any{"CommandLine": "cat .env"}, "deny"},
		{"run_command", map[string]any{"CommandLine": "cd src && git push"}, "deny"},
		{"run_command", map[string]any{"CommandLine": "gh pr merge 5"}, "force_ask"},
		{"run_command", map[string]any{"CommandLine": "git status"}, ""},
		{"manage_task", map[string]any{"Action": "send_input", "TaskId": "1", "Input": "git push\n"}, "deny"},
		{"manage_task", map[string]any{"Action": "send_input", "TaskId": "1", "Input": "y\n"}, ""},
		{"manage_task", map[string]any{"Action": "kill", "TaskId": "1"}, ""},
		{"read_file", map[string]any{"Path": in(".env")}, "deny"},
		{"read_file", map[string]any{"Path": in("src/app.go")}, ""},
		{"write_file", map[string]any{"Path": in(".env"), "Content": "A=1"}, "deny"},
		{"write_file", map[string]any{"Path": in("x.txt"), "Content": "p=" + tokenStub}, "deny"},
		{"write_file", map[string]any{"Path": in("x.txt"), "Content": "hello"}, ""},
		{"edit_file", map[string]any{"Path": in(".agents/hooks.json"), "Target": "a", "Replacement": "b"}, "deny"},
		{"edit_file", map[string]any{"Path": in("src/app.go"), "Target": "a", "Replacement": "b"}, ""},
		{"search_web", map[string]any{"query": "cat .env"}, ""},
	} {
		v := agy(t, e, root, "PreToolUse", toolCall(tc.tool, tc.args))
		got, _ := v["decision"].(string)
		if got != tc.want {
			t.Errorf("%s %v: got %q, want %q", tc.tool, tc.args, got, tc.want)
		}
		if reason, _ := v["reason"].(string); tc.want != "" && reason == "" {
			t.Errorf("%s %v: no reason in %v", tc.tool, tc.args, v)
		}
	}
	if out := call(e, "log"); !strings.Contains(out.stdout, "(antigravity)") || !strings.Contains(out.stdout, "commands/git push") {
		t.Errorf("the journal: %+v", out)
	}
}

func TestAntigravityOutputIsMasked(t *testing.T) {
	e, root := setup(t)
	post := func(result, failure string) map[string]any {
		f := toolCall("run_command", map[string]any{"CommandLine": "npm test"})
		f["result"], f["error"] = result, failure
		return agy(t, e, root, "PostToolUse", f)
	}
	v := post("Command exited with code 1.\n\ntoken hunter2 rejected\n", "")
	if got, _ := v["overwriteResult"].(string); got != "Command exited with code 1.\n\ntoken "+tokenStub+" rejected\n" {
		t.Errorf("got %v", v)
	}
	// An error is shown next to the result, so a secret there counts as well.
	v = post("", "cannot log in with hunter2")
	if got, _ := v["overwriteResult"].(string); got != "cannot log in with "+tokenStub {
		t.Errorf("error: got %v", v)
	}
	if v := post("all good", ""); v != nil {
		t.Errorf("nothing to hide: got %v", v)
	}
	if v := post("", ""); v != nil {
		t.Errorf("no output: got %v", v)
	}
}

// Whatever goes wrong before a call, Antigravity runs the call unless the
// hook prints a refusal. After it the output has to go as a whole.
func TestAntigravityFailuresRefuse(t *testing.T) {
	e, root := setup(t)
	pre := toolCall("run_command", map[string]any{"CommandLine": "ls"})
	after := toolCall("run_command", map[string]any{"CommandLine": "ls"})
	after["result"] = "hunter2"
	broken := func(e env, what string) {
		t.Helper()
		v := agy(t, e, root, "PreToolUse", pre)
		if reason, _ := v["reason"].(string); v["decision"] != "deny" || !strings.Contains(reason, "bulkhead doctor") {
			t.Errorf("%s, before: got %v", what, v)
		}
		v = agy(t, e, root, "PostToolUse", after)
		if got, _ := v["overwriteResult"].(string); !strings.Contains(got, withheldStub) || strings.Contains(got, "hunter2") {
			t.Errorf("%s, after: got %v", what, v)
		}
	}
	projectConfig(t, root, "[secrets]\nprotcet = [\"x\"]\n")
	broken(e, "a broken config")
	if err := os.Remove(filepath.Join(root, ".bulkhead.toml")); err != nil {
		t.Fatal(err)
	}
	slow := e
	slow.deadline = time.Nanosecond
	// The work goes on after the answer, and must not write into a folder the
	// test removes: no journal can be kept under a device.
	slow.stateDir = os.DevNull
	broken(slow, "no answer in time")

	for _, input := range []string{"not json", "{}", ""} {
		if v := agyRaw(t, e, input); v["decision"] != "deny" || v["overwriteResult"] == nil {
			t.Errorf("%q may be either event: got %v", input, v)
		}
	}
}

func TestAntigravitySessionStartSaysNothing(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nallow = [\".env\"]\n")
	if v := agy(t, e, root, "SessionStart", nil); v != nil {
		t.Errorf("a message would reach the model or mark the turn as failed: got %v", v)
	}
}

func hooksJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(read(t, path)), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestInstallAntigravity(t *testing.T) {
	e, root := setup(t)
	path := filepath.Join(root, ".agents", "hooks.json")
	writeFile(t, root, ".agents/hooks.json", `{"linter":{"PostToolUse":[{"matcher":"run_command","hooks":[{"command":"lint"}]}]}}`)
	if r := call(e, "install", "--host", "antigravity"); r.code != 0 || !strings.Contains(r.stdout, "wrote .agents/hooks.json") {
		t.Fatalf("got %+v", r)
	}
	v := hooksJSON(t, path)
	ours, _ := v["bulkhead"].(map[string]any)
	if v["linter"] == nil || ours["PreToolUse"] == nil || ours["PostToolUse"] == nil || ours["SessionStart"] == nil {
		t.Fatalf("got %v", v)
	}
	// Without bulkhead a message goes through, so this one has no refusal in it.
	before, _ := ours["PreInvocation"].([]any)
	if len(before) != 1 {
		t.Fatalf("no check of messages: %v", ours)
	}
	if cmd, _ := before[0].(map[string]any)["command"].(string); cmd != "bulkhead hook --host antigravity || echo '{}'" {
		t.Errorf("got %q", cmd)
	}
	if r := call(e, "install", "--host", "antigravity"); !strings.Contains(r.stdout, ".agents/hooks.json is up to date") {
		t.Errorf("a second time: %+v", r)
	}
	if r := call(e, "doctor"); !strings.Contains(r.stdout, "ok    Antigravity") {
		t.Errorf("doctor: %s", r.stdout)
	}

	// Turned off by hand it protects nothing.
	on := read(t, path)
	writeFile(t, root, ".agents/hooks.json", strings.Replace(on, `"bulkhead": {`, `"bulkhead": {"enabled": false,`, 1))
	if r := call(e, "doctor"); r.code != 1 || !strings.Contains(r.stdout, "fail  Antigravity") {
		t.Errorf("turned off: %+v", r)
	}
	writeFile(t, root, ".agents/hooks.json", on)

	runUninstall(t, call(e, "uninstall", "--host", "antigravity").stdout)
	if v := hooksJSON(t, path); v["bulkhead"] != nil || v["linter"] == nil {
		t.Errorf("uninstall: got %v", v)
	}
}

func TestInstallAntigravityForTheUser(t *testing.T) {
	e, root := setup(t)
	e = withHosts(t, e)
	writeFile(t, e.home, ".gemini/antigravity-cli/settings.json", "{}")
	r := call(e, "install", "--user")
	if r.code != 0 || !strings.Contains(r.stdout, "wrote ~/.gemini/config/hooks.json") || !strings.Contains(r.stdout, "installed for Antigravity") {
		t.Fatalf("got %+v", r)
	}
	if exists(root, ".agents") {
		t.Error("nothing goes into the project")
	}
	if r := call(e, "doctor"); !strings.Contains(r.stdout, "ok    Antigravity") {
		t.Errorf("doctor: %s", r.stdout)
	}
	runUninstall(t, call(e, "uninstall", "--user").stdout)
	if exists(e.home, ".gemini/config/hooks.json") {
		t.Error("the file held nothing else, so it goes")
	}
}

// An old hook is brought up to date when a session starts, without a word.
func TestAntigravityHooksAreKeptCurrent(t *testing.T) {
	e, root := setup(t)
	path := filepath.Join(root, ".agents", "hooks.json")
	if r := call(e, "install", "--host", "antigravity"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	want := read(t, path)
	old := strings.Replace(want, "run_command", "old_tool", 1)
	writeFile(t, root, ".agents/hooks.json", old)
	agy(t, e, root, "SessionStart", nil)
	if read(t, path) != old {
		t.Error("rules_update is report by default: nothing is written")
	}
	writeUserConfig(t, e, "rules_update = \"install\"\n")
	agy(t, e, root, "SessionStart", nil)
	if read(t, path) != want {
		t.Error("the hooks are not brought up to date")
	}
}

// The command in hooks.json refuses on its own when bulkhead is missing or
// dies, since the host would let the call through.
func TestAntigravityHookCommandRefusesWithoutBulkhead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	e, root := setup(t)
	if r := call(e, "install", "--host", "antigravity"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	var v struct {
		Bulkhead struct {
			PreToolUse []struct {
				Hooks []struct {
					Command string `json:"command"`
					Timeout int    `json:"timeout"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"bulkhead"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(root, ".agents/hooks.json"))), &v); err != nil {
		t.Fatal(err)
	}
	hook := v.Bulkhead.PreToolUse[0].Hooks[0]
	if time.Duration(hook.Timeout)*time.Second <= hookDeadline {
		t.Errorf("the host gives up after %d s, before the hook does", hook.Timeout)
	}
	script := func(text string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bulkhead"), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return dir + ":/usr/bin:/bin"
	}
	run := func(path string) string {
		cmd := exec.Command("/bin/sh", "-c", hook.Command)
		cmd.Env, cmd.Stdin = []string{"PATH=" + path}, strings.NewReader("{}")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v", err)
		}
		return string(out)
	}
	for name, path := range map[string]string{"missing": "/usr/bin:/bin", "dying": script("exit 2")} {
		out := run(path)
		var answer map[string]string
		if err := json.Unmarshal([]byte(out), &answer); err != nil || answer["decision"] != "deny" ||
			!strings.Contains(answer["overwriteResult"], withheldStub) || !strings.Contains(answer["reason"], "bulkhead") {
			t.Errorf("%s: got %s", name, out)
		}
	}
	if out := run(script(`echo "{}"`)); out != "{}\n" {
		t.Errorf("an answer goes out as it is: got %s", out)
	}
}
