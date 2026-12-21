package host

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

func pre(t *testing.T, h Host, d core.Decision) (string, string) {
	t.Helper()
	out, err := h.Pre(d)
	if err != nil {
		t.Fatal(err)
	}
	if out == nil {
		return "", ""
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	return decision(v)
}

func TestClaudeAsks(t *testing.T) {
	d, reason := pre(t, Claude, core.Decision{Verdict: core.Ask, Reason: "force push"})
	if d != "ask" || reason != "force push" {
		t.Errorf("got %q %q", d, reason)
	}
}

// Codex treats an ask as a failed hook and runs the call, so an ask must
// never reach it.
func TestCodexNeverReceivesAsk(t *testing.T) {
	d, reason := pre(t, Codex, core.Decision{Verdict: core.Ask, Reason: "force push"})
	if d != "deny" || !strings.Contains(reason, "force push") || !strings.Contains(reason, "confirmation") {
		t.Errorf("default fallback: got %q %q", d, reason)
	}
	if d, _ := pre(t, Codex.WithAskFallback(core.Allow), core.Decision{Verdict: core.Ask}); d != "" {
		t.Errorf("allow fallback must print nothing, got %q", d)
	}
	if d, _ := pre(t, Codex.WithAskFallback(core.Ask), core.Decision{Verdict: core.Ask}); d != "deny" {
		t.Errorf("ask is no valid fallback and must keep deny, got %q", d)
	}
	if d, _ := pre(t, Claude.WithAskFallback(core.Deny), core.Decision{Verdict: core.Ask}); d != "ask" {
		t.Errorf("a host that can ask ignores the fallback, got %q", d)
	}
}

func TestAllowPrintsNothingAndDenyPassesThrough(t *testing.T) {
	for _, h := range []Host{Claude, Codex} {
		if d, _ := pre(t, h, core.Decision{}); d != "" {
			t.Errorf("%s: allow printed %q", h.Name(), d)
		}
		if d, r := pre(t, h, core.Decision{Verdict: core.Deny, Reason: "no"}); d != "deny" || r != "no" {
			t.Errorf("%s: got %q %q", h.Name(), d, r)
		}
	}
}

func TestActionKinds(t *testing.T) {
	cases := []struct {
		tool  string
		input map[string]any
		kind  core.Kind
		paths []string
	}{
		{"Bash", map[string]any{"command": "ls"}, core.Command, nil},
		{"Read", map[string]any{"file_path": "a"}, core.Read, []string{"a"}},
		{"Glob", map[string]any{"pattern": "*"}, core.Read, nil},
		{"Write", map[string]any{"file_path": "b"}, core.Write, []string{"b"}},
		{"apply_patch", map[string]any{"command": "*** Begin Patch\n*** Add File: x\n*** Move to: y\n*** End Patch\n"}, core.Write, []string{"x", "y"}},
		{"mcp__fs__read_file", map[string]any{"path": "c"}, core.Other, nil},
	}
	for _, tc := range cases {
		a := Codex.Action(Event{ToolName: tc.tool, ToolInput: tc.input, SessionID: "s1"}, []string{"A=1"})
		if a.Kind != tc.kind || strings.Join(a.Paths, ",") != strings.Join(tc.paths, ",") || a.SessionID != "s1" || len(a.Env) != 1 {
			t.Errorf("%s: got %+v", tc.tool, a)
		}
	}
}
