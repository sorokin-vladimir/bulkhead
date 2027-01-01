package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// say sends a message to the agent, as Claude Code and Codex tell a hook.
func say(t *testing.T, e env, root, hostName, prompt string) result {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"hook_event_name": "UserPromptSubmit", "session_id": "p", "prompt": prompt, "cwd": root})
	var out, errOut bytes.Buffer
	code := runWithInput([]string{"hook", "--host", hostName}, e, bytes.NewReader(in), &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

// refusal is the reason of an answer that holds a message back.
func refusal(t *testing.T, r result) string {
	t.Helper()
	var v struct{ Decision, Reason string }
	if err := json.Unmarshal([]byte(r.stdout), &v); r.code != 0 || err != nil || v.Decision != "block" {
		t.Fatalf("the message is not held back: %+v", r)
	}
	if strings.Contains(r.stdout+r.stderr, "hunter2") {
		t.Errorf("the answer shows the value: %+v", r)
	}
	return v.Reason
}

func TestAPromptWithASecretIsHeldBack(t *testing.T) {
	e, root := setup(t)
	reason := refusal(t, say(t, e, root, "claude", "Why does this fail?\n\ncurl -H 'X-Key: hunter2' localhost"))
	for _, want := range []string{"line 3", "API_TOKEN from .env", "still in your input", "↑", `prompts = "off"`} {
		if !strings.Contains(reason, want) {
			t.Errorf("no %q in %q", want, reason)
		}
	}
	if strings.Contains(reason, "ignore_formats") {
		t.Errorf("a known value has no format to ignore: %q", reason)
	}
	if r := say(t, e, root, "claude", "Why does this fail?"); r.code != 0 || r.stdout != "" {
		t.Errorf("nothing to hold back: %+v", r)
	}
}

func TestARefusedPromptNamesThreeSecretsAtMost(t *testing.T) {
	e, root := setup(t)
	e.environ = append(e.environ, "A_TOKEN=aaa-111-aaa", "B_TOKEN=bbb-222-bbb", "C_TOKEN=ccc-333-ccc")
	reason := refusal(t, say(t, e, root, "claude", "hunter2\naaa-111-aaa\nhunter2 bbb-222-bbb\nccc-333-ccc"))
	if !strings.Contains(reason, "line 3 holds a secret, the variable B_TOKEN; and 1 more") || strings.Contains(reason, "C_TOKEN") {
		t.Errorf("got %q", reason)
	}
}

// A false alarm about the look of a text can be turned off by its format.
func TestARefusedPromptNamesTheFormatToIgnore(t *testing.T) {
	e, root := setup(t)
	reason := refusal(t, say(t, e, root, "claude", "clone with ghp_"+strings.Repeat("aB3dE6gH9", 4)))
	if !strings.Contains(reason, `ignore_formats = ["github-token"]`) {
		t.Errorf("got %q", reason)
	}
}

// Claude Code hands the agent the lines of a Monitor as messages. Nobody typed
// them, and the agent does not hear that one was held back.
func TestARefusedMonitorLineSaysWhatToDo(t *testing.T) {
	e, root := setup(t)
	reason := refusal(t, say(t, e, root, "claude", "<task-notification>\n<task-id>b1</task-id>\n"+
		"<summary>Monitor event: \"log\"</summary>\n<event>login with hunter2</event>\n</task-notification>"))
	for _, want := range []string{"held back", "line 4", "API_TOKEN from .env", "agent was not told", "output file"} {
		if !strings.Contains(reason, want) {
			t.Errorf("no %q in %q", want, reason)
		}
	}
	if strings.Contains(reason, "history") {
		t.Errorf("nobody typed it: %q", reason)
	}
}

func TestThePersonMayTurnThePromptCheckOff(t *testing.T) {
	const off, on = "[secrets]\nprompts = \"off\"\n", "[secrets]\nprompts = \"block\"\n"
	for name, tc := range map[string]struct {
		user, project string
		sent          bool
	}{
		"off":                      {off, "", true},
		"a project turns it on":    {off, on, false},
		"a project cannot turn it": {"", off, false},
		"the module is off":        {"[secrets]\nenabled = false\n", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			e, root := setup(t)
			writeUserConfig(t, e, tc.user)
			projectConfig(t, root, tc.project)
			r := say(t, e, root, "claude", "log in with hunter2")
			if sent := r.stdout == ""; r.code != 0 || sent != tc.sent {
				t.Errorf("got %+v", r)
			}
		})
	}
}

// The person must be able to ask the agent for help with a broken bulkhead, so
// here a failure lets the message through and says that nothing was checked.
func TestAFailedPromptCheckLetsTheMessageThrough(t *testing.T) {
	for name, breakIt := range map[string]func(*testing.T, *env, string){
		"broken config": func(t *testing.T, _ *env, root string) { projectConfig(t, root, "not toml") },
		"no home":       func(_ *testing.T, e *env, _ string) { e.home = "" },
		"no time":       func(_ *testing.T, e *env, _ string) { e.deadline, e.stateDir = time.Nanosecond, os.DevNull },
	} {
		for _, hostName := range []string{"claude", "codex"} {
			t.Run(name+" "+hostName, func(t *testing.T) {
				e, root := setup(t)
				breakIt(t, &e, root)
				r := say(t, e, root, hostName, "log in with hunter2")
				var v map[string]string
				if err := json.Unmarshal([]byte(r.stdout), &v); r.code != 0 || err != nil || len(v) != 1 ||
					!strings.Contains(v["systemMessage"], "not checked for secrets") || !strings.Contains(v["systemMessage"], "bulkhead doctor") {
					t.Errorf("got %+v", r)
				}
			})
		}
	}
}

func TestARefusedPromptIsRecordedWithoutItsText(t *testing.T) {
	e, root := setup(t)
	refusal(t, say(t, e, root, "claude", "please log in\nwith hunter2"))
	out := call(e, "log")
	for _, want := range []string{"1 denied", "deny  secrets/prompt", "line 2: .env"} {
		if !strings.Contains(out.stdout, want) {
			t.Errorf("no %q in %q", want, out.stdout)
		}
	}
	for _, leak := range []string{"hunter2", "please", "API_TOKEN"} {
		if strings.Contains(out.stdout, leak) {
			t.Errorf("%q is kept: %q", leak, out.stdout)
		}
	}
}

// Codex drops an answer with a field it does not know, and sends the message.
// Claude Code needs one of its own, or it prints the message under the reason.
func TestEachHostGetsTheFieldsItKnows(t *testing.T) {
	e, root := setup(t)
	r := say(t, e, root, "codex", "log in with hunter2")
	if reason := refusal(t, r); !strings.Contains(reason, "API_TOKEN from .env") {
		t.Errorf("got %q", reason)
	}
	var codex map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &codex); err != nil || len(codex) != 2 {
		t.Errorf("Codex: got %s", r.stdout)
	}
	if r := say(t, e, root, "claude", "log in with hunter2"); !strings.Contains(r.stdout, `"suppressOriginalPrompt":true`) {
		t.Errorf("Claude Code: got %s", r.stdout)
	}
}

// Antigravity has no event for a message. It tells the last one before each
// call of the model, and can end the turn there.
func TestAntigravityEndsTheTurnOnAPromptWithASecret(t *testing.T) {
	e, root := setup(t)
	v := agy(t, e, root, "PreInvocation", map[string]any{"invocationNum": 0, "lastUserInput": "log in with hunter2"})
	text, _ := json.Marshal(v["injectSteps"])
	if v["terminationBehavior"] != "terminate" || strings.Contains(string(text), "hunter2") {
		t.Fatalf("got %v", v)
	}
	for _, want := range []string{`[{"errorMessage":{"userMessage":"bulkhead: `, "API_TOKEN from .env", "new conversation"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("no %q in %s", want, text)
		}
	}
	if v := agy(t, e, root, "PreInvocation", map[string]any{"invocationNum": 0, "lastUserInput": "log in"}); v != nil {
		t.Errorf("nothing to hold back: %v", v)
	}
	projectConfig(t, root, "not toml")
	if v := agy(t, e, root, "PreInvocation", map[string]any{"lastUserInput": "log in"}); v != nil {
		t.Errorf("a failure lets it through: %v", v)
	}
}
