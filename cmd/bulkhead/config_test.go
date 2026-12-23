package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

// preDecision runs the hook on a PreToolUse event and returns the decision.
func preDecision(t *testing.T, e env, root, tool string, input map[string]any) string {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input, "cwd": root})
	var out, errOut bytes.Buffer
	if code := runWithInput([]string{"hook", "--host", "claude"}, e, bytes.NewReader(in), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if out.Len() == 0 {
		return "allow"
	}
	var v struct {
		HSO struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatalf("output is not JSON: %s", out.String())
	}
	return v.HSO.Decision
}

// A cloned repository cannot lift its own protection, and the person hears
// about the attempt wherever bulkhead talks to them.
func TestProjectConfigCannotLiftProtection(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nallow = [\".env\"]\nuse_defaults = false\n")
	if r := call(e, "check", ".env"); r.code != 1 || !strings.Contains(r.stdout, "protected") {
		t.Errorf(".env stays protected: %+v", r)
	}
	if d := preDecision(t, e, root, "Read", map[string]any{"file_path": filepath.Join(root, ".env")}); d != "deny" {
		t.Errorf("the hook still denies reading it, got %s", d)
	}
	r := call(e, "install", "--host", "claude")
	if !strings.Contains(r.stdout, "ignored secrets.use_defaults, secrets.allow") {
		t.Errorf("install names what it ignored: %q", r.stdout)
	}
	if msg := startSession(t, e, root, "claude", "startup"); !strings.Contains(msg, "ignored secrets.use_defaults, secrets.allow") {
		t.Errorf("session start names it: %q", msg)
	}
	if r := call(e, "doctor"); !strings.Contains(flat(r.stdout), "config") || !strings.Contains(flat(r.stdout), "only the user config may weaken") {
		t.Errorf("doctor names it: %s", r.stdout)
	}
}

func TestUserConfigCanLiftProtection(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "[secrets]\nallow = [\".env\"]\n")
	if r := call(e, "check", ".env"); r.code != 0 {
		t.Errorf("the person may open a file up: %+v", r)
	}
	if msg := startSession(t, e, root, "claude", "startup"); strings.Contains(msg, "ignored") {
		t.Errorf("nothing to report: %q", msg)
	}
}

// With the secrets module off, nothing is protected but the protection itself.
func TestSecretsOffKeepsSelfProtection(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "[secrets]\nenabled = false\n")
	if r := call(e, "check", ".env"); r.code != 0 {
		t.Errorf(".env is open with the module off: %+v", r)
	}
	if d := preDecision(t, e, root, "Write", map[string]any{"file_path": filepath.Join(root, ".bulkhead.toml"), "content": ""}); d != "deny" {
		t.Errorf("the config stays read-only to the agent, got %s", d)
	}
}

// The input is what Claude Code sends: a notebook has its own path field.
func TestNotebookEditIsChecked(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nprotect = [\"private/**\"]\nreadonly = [\"report.ipynb\"]\n")
	for name, want := range map[string]string{
		"private/keys.ipynb": "deny",
		"report.ipynb":       "deny",
		"draft.ipynb":        "allow",
	} {
		input := map[string]any{"notebook_path": filepath.Join(root, name), "cell_id": "c1", "new_source": "2"}
		if d := preDecision(t, e, root, "NotebookEdit", input); d != want {
			t.Errorf("%s: got %s, want %s", name, d, want)
		}
	}
}

// The attempt is named at every start, also where the rules are not checked
// again, and the installed hook has to run there.
func TestEverySessionStartNamesIgnoredEntries(t *testing.T) {
	for host, file := range map[string]string{"claude": ".claude/settings.json", "codex": ".codex/hooks.json"} {
		e, root := setup(t)
		call(e, "install", "--host", host)
		var hooks struct {
			Hooks struct{ SessionStart []struct{ Matcher string } }
		}
		if err := json.Unmarshal([]byte(read(t, filepath.Join(root, file))), &hooks); err != nil || len(hooks.Hooks.SessionStart) != 1 {
			t.Fatalf("%s: %v %+v", host, err, hooks)
		}
		matcher := regexp.MustCompile("^(?:" + hooks.Hooks.SessionStart[0].Matcher + ")$")

		projectConfig(t, root, "[secrets]\nallow = [\".env\"]\nreadonly = [\"policy.yml\"]\n")
		for _, source := range []string{"startup", "resume", "clear", "compact", "fork"} {
			if !matcher.MatchString(source) {
				t.Errorf("%s: the installed hook does not run on %s", host, source)
			}
			msg := startSession(t, e, root, host, source)
			if !strings.Contains(msg, "ignored secrets.allow") {
				t.Errorf("%s: %s does not name the entry: %q", host, source, msg)
			}
			checked := source == "startup" || source == "resume"
			if strings.Contains(msg, "bulkhead install") != checked {
				t.Errorf("%s: %s checks the rules = %v, want %v: %q", host, source, !checked, checked, msg)
			}
		}
	}
}

func TestUnknownConfigKeyStopsTheHook(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nprotcet = [\"vault.dat\"]\n")
	in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "cwd": root})
	var out, errOut bytes.Buffer
	if code := runWithInput([]string{"hook", "--host", "claude"}, e, bytes.NewReader(in), &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown key") {
		t.Errorf("a typo fails closed and says why: %d %q", code, errOut.String())
	}
}

func TestCodexAskFallbackComesFromTheUserConfig(t *testing.T) {
	e, _ := setup(t)
	for _, tc := range []struct {
		ask  string
		want bool // whether the ask comes out as a deny
	}{{config.AskDeny, true}, {config.AskAllow, false}} {
		a, err := adapterNamed(e, config.Config{CodexAsk: tc.ask}, "codex")
		if err != nil {
			t.Fatal(err)
		}
		out, err := a.Pre(core.Decision{Verdict: core.Ask, Reason: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if denied := strings.Contains(string(out), `"deny"`); denied != tc.want {
			t.Errorf("codex.ask = %s: got %s", tc.ask, out)
		}
	}
}
