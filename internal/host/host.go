// Package host speaks the hook protocols of the agent hosts. It turns a hook
// event into a core.Action, and the engine's decision or filtered output
// back into what the host expects on stdout. Modules never see host
// specifics: tool names, patch formats and output shapes stay here.
package host

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

// Host is one agent host's hook protocol.
type Host struct {
	name string
	// askFallback is what an ask becomes on a host that cannot ask.
	askFallback core.Verdict
	canAsk      bool
}

// Claude is Claude Code.
var Claude = Host{name: "claude", canAsk: true}

// Codex is the Codex CLI. Its hooks parse an ask but do not support it: the
// hook run counts as failed and the tool call goes ahead. So an ask never
// reaches Codex; it becomes a deny unless WithAskFallback says otherwise.
var Codex = Host{name: "codex", askFallback: core.Deny}

// WithAskFallback returns the host with ask turned into v (Allow or Deny)
// when the host cannot ask. Hosts that can ask ignore it.
func (h Host) WithAskFallback(v core.Verdict) Host {
	if v == core.Allow || v == core.Deny {
		h.askFallback = v
	}
	return h
}

// Name is the host's name in flags, config and log file names.
func (h Host) Name() string { return h.name }

// ByName returns the host called name.
func ByName(name string) (Host, bool) {
	switch name {
	case Claude.name:
		return Claude, true
	case Codex.name:
		return Codex, true
	}
	return Host{}, false
}

// Event is the part of a hook's stdin JSON that bulkhead reads. Claude Code
// and Codex share these field names.
type Event struct {
	HookEventName string         `json:"hook_event_name"`
	SessionID     string         `json:"session_id"`
	Source        string         `json:"source"`
	ToolName      string         `json:"tool_name"`
	ToolInput     map[string]any `json:"tool_input"`
	ToolResponse  any            `json:"tool_response"`
	Cwd           string         `json:"cwd"`
}

// Parse reads a hook event. An empty cwd becomes the hook's own directory.
func Parse(input []byte) (Event, error) {
	var ev Event
	if err := json.Unmarshal(input, &ev); err != nil {
		return Event{}, fmt.Errorf("hook input is not JSON: %w", err)
	}
	if ev.Cwd == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return Event{}, err
		}
		ev.Cwd = cwd
	}
	return ev, nil
}

// Action turns a tool event into a core.Action; env is the environment the
// hook inherited.
func (h Host) Action(ev Event, env []string) core.Action {
	a := core.Action{Tool: ev.ToolName, Cwd: ev.Cwd, Env: env, SessionID: ev.SessionID}
	str := func(key string) string { s, _ := ev.ToolInput[key].(string); return s }
	nonEmpty := func(ps ...string) []string {
		var out []string
		for _, p := range ps {
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	switch ev.ToolName {
	case "Bash", "PowerShell":
		a.Kind, a.Command = core.Command, str("command")
	case "Read", "NotebookRead":
		a.Kind, a.Paths = core.Read, nonEmpty(str("file_path"))
	case "Grep", "Glob":
		a.Kind, a.Paths = core.Read, nonEmpty(str("path"))
	case "Edit", "Write", "NotebookEdit", "MultiEdit":
		a.Kind, a.Paths = core.Write, nonEmpty(str("file_path"))
	case "apply_patch":
		a.Kind = core.Write
		for _, v := range ev.ToolInput {
			if s, ok := v.(string); ok {
				for _, m := range patchFile.FindAllStringSubmatch(s, -1) {
					a.Paths = append(a.Paths, strings.TrimSpace(m[1]))
				}
			}
		}
	}
	return a
}

var patchFile = regexp.MustCompile(`(?m)^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$`)

// Pre renders a PreToolUse decision: nothing when the call may go ahead.
func (h Host) Pre(d core.Decision) ([]byte, error) {
	v, reason := d.Verdict, d.Reason
	if v == core.Ask && !h.canAsk {
		v = h.askFallback
		reason = "this needs your confirmation, which " + h.name + " hooks cannot ask for, so it is refused: " + reason
	}
	if v == core.Allow {
		return nil, nil
	}
	return json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       v.String(),
		"permissionDecisionReason": reason,
	}})
}

// Post renders filtered tool output: nothing when it did not change.
func (h Host) Post(out any, changed bool) ([]byte, error) {
	if !changed {
		return nil, nil
	}
	if h.canAsk {
		// Claude Code replaces the result in place.
		return json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName":     "PostToolUse",
			"updatedToolOutput": out,
		}})
	}
	// Codex cannot replace a result in place; blocking with a reason puts
	// the filtered output where the result would have been.
	text, ok := out.(string)
	if !ok {
		b, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		text = string(b)
	}
	return json.Marshal(map[string]any{
		"decision": "block",
		"reason":   "Tool output, with secret values masked by bulkhead:\n" + text,
	})
}

// Handle answers one PreToolUse or PostToolUse event with the engine that
// engineFor builds for the event's directory. Other events print nothing.
func Handle(h Host, ev Event, env []string, engineFor func(cwd string) (core.Engine, error)) ([]byte, error) {
	if ev.HookEventName != "PreToolUse" && ev.HookEventName != "PostToolUse" {
		return nil, nil
	}
	e, err := engineFor(ev.Cwd)
	if err != nil {
		return nil, err
	}
	a := h.Action(ev, env)
	if ev.HookEventName == "PreToolUse" {
		return h.Pre(e.Decide(a))
	}
	if ev.ToolResponse == nil {
		return nil, nil
	}
	out, changed, err := e.Filter(a, ev.ToolResponse)
	if err != nil {
		return nil, err
	}
	return h.Post(out, changed)
}
