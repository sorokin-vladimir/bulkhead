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
	// canReplace tells that a hook can put another output in place of a
	// tool's result.
	canReplace bool
	// echoes tells that the host prints a message a hook held back, unless
	// the hook says not to.
	echoes bool
	// cut matches the mark of a gap in an output the host shortened before
	// its hooks get it.
	cut *regexp.Regexp
}

// Claude is Claude Code.
var Claude = Host{name: "claude", canAsk: true, canReplace: true, echoes: true}

// Codex is the Codex CLI. Its hooks parse an ask but do not support it: the
// hook run counts as failed and the tool call goes ahead. So an ask never
// reaches Codex; it becomes a deny unless WithAskFallback says otherwise.
// Of a long output its hooks get only the start and the end.
var Codex = Host{name: "codex", askFallback: core.Deny,
	cut: regexp.MustCompile(`…\d+ (?:tokens|chars) truncated…`)}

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

// Event is the part of a hook's stdin JSON that bulkhead reads. Claude Code
// and Codex share these field names.
type Event struct {
	HookEventName string         `json:"hook_event_name"`
	SessionID     string         `json:"session_id"`
	Source        string         `json:"source"`
	ToolName      string         `json:"tool_name"`
	ToolInput     map[string]any `json:"tool_input"`
	ToolResponse  any            `json:"tool_response"`
	ToolUseID     string         `json:"tool_use_id"`
	Cwd           string         `json:"cwd"`
	// Prompt is the message of a PromptEvent.
	Prompt string `json:"prompt"`
}

// PromptEvent is the event of a message on its way to the agent.
const PromptEvent = "UserPromptSubmit"

// Automatic tells a message the host wrote, such as a line of a Monitor, from
// one the person typed.
func (ev Event) Automatic() bool {
	return strings.HasPrefix(strings.TrimSpace(ev.Prompt), "<task-notification>")
}

// Parse reads a hook event. An empty cwd becomes the hook's own directory.
func Parse(input []byte) (Event, error) {
	var ev Event
	if err := json.Unmarshal(input, &ev); err != nil {
		return Event{}, fmt.Errorf("hook input is not JSON: %w", err)
	}
	return ev.InDirectory()
}

// InDirectory is the event with the hook's own directory in place of none.
func (ev Event) InDirectory() (Event, error) {
	if ev.Cwd == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return Event{}, err
		}
		ev.Cwd = cwd
	}
	return ev, nil
}

// Parse implements Protocol.
func (Host) Parse(input []byte) (Event, error) { return Parse(input) }

// Nothing implements Protocol.
func (Host) Nothing() []byte { return nil }

// Message implements Protocol.
func (Host) Message(lines []string) ([]byte, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	return json.Marshal(map[string]string{"systemMessage": strings.Join(lines, " | ")})
}

// HoldBack implements Protocol. Only Claude Code knows suppressOriginalPrompt:
// Codex takes an answer with an unknown field for a failed hook and sends the
// message.
func (h Host) HoldBack(reason string) ([]byte, error) {
	out := map[string]any{"decision": "block", "reason": reason}
	if h.echoes {
		out["hookSpecificOutput"] = map[string]any{"hookEventName": PromptEvent, "suppressOriginalPrompt": true}
	}
	return json.Marshal(out)
}

// Refuse implements Protocol: exit code 2 does it.
func (Host) Refuse(string, error) []byte { return nil }

// Action turns a tool event into a core.Action; env is the environment the
// hook inherited.
func (h Host) Action(ev Event, env []string) core.Action {
	a := core.Action{Tool: ev.ToolName, Cwd: ev.Cwd, Env: env, SessionID: ev.SessionID, Cut: h.cut}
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
	case "Bash", "PowerShell", "Monitor":
		a.Kind, a.Command = core.Command, str("command")
	case "Read":
		a.Kind, a.Paths = core.Read, nonEmpty(str("file_path"))
	case "NotebookRead":
		a.Kind, a.Paths = core.Read, nonEmpty(str("notebook_path"))
	case "Grep", "Glob":
		a.Kind, a.Paths = core.Read, nonEmpty(str("path"))
	case "Edit", "Write", "MultiEdit":
		a.Kind, a.Paths = core.Write, nonEmpty(str("file_path"))
		a.Written = nonEmpty(str("content"), str("new_string"))
		edits, _ := ev.ToolInput["edits"].([]any)
		for _, e := range edits {
			if m, ok := e.(map[string]any); ok {
				s, _ := m["new_string"].(string)
				a.Written = append(a.Written, nonEmpty(s)...)
			}
		}
	case "NotebookEdit":
		a.Kind, a.Paths = core.Write, nonEmpty(str("notebook_path"))
		a.Written = nonEmpty(str("new_source"))
	case "apply_patch":
		a.Kind = core.Write
		for _, v := range ev.ToolInput {
			if s, ok := v.(string); ok {
				for _, m := range patchAdded.FindAllStringSubmatch(s, -1) {
					a.Written = append(a.Written, m[1])
				}
				for _, m := range patchFile.FindAllStringSubmatch(s, -1) {
					a.Paths = append(a.Paths, strings.TrimSpace(m[1]))
				}
			}
		}
	}
	return a
}

var patchFile = regexp.MustCompile(`(?m)^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$`)

// patchAdded matches the lines a patch adds.
var patchAdded = regexp.MustCompile(`(?m)^\+(.*)$`)

// Sent is the verdict the host gets for v: an ask turns into the fallback on
// a host that cannot ask.
func (h Host) Sent(v core.Verdict) core.Verdict {
	if v == core.Ask && !h.canAsk {
		return h.askFallback
	}
	return v
}

// Pre renders a PreToolUse decision: nothing when the call may go ahead.
func (h Host) Pre(d core.Decision) ([]byte, error) {
	v, reason := h.Sent(d.Verdict), d.Reason
	if v != d.Verdict {
		reason = "this needs your confirmation, which " + h.name + " hooks cannot ask for, so it is refused: " + strings.TrimSuffix(reason, ". Allow it?") +
			". Do not look for another way: tell the user what you wanted to do and leave it to them"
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
	if h.canReplace {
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

// Withheld is the stub for a whole output that could not be masked.
const Withheld = "[REDACTED:ERROR:masking-failed] bulkhead could not mask this output, so it is withheld. The tool did run. Ask the person to run bulkhead doctor."

// Withhold renders the answer that puts Withheld in place of out.
func (h Host) Withhold(out any) ([]byte, error) {
	if !h.canReplace {
		return h.Post(Withheld, true)
	}
	return h.Post(withheld("", out), true)
}

// Fields that say what kind of result this is, not what is in it, and the
// look of their values. Claude Code shows the original output when a
// replacement does not have the shape of the tool's result, so these stay.
var (
	shapeFields = map[string]bool{"type": true, "mode": true, "status": true, "media_type": true}
	shapeValue  = regexp.MustCompile(`^[A-Za-z][A-Za-z_/.-]{0,31}$`)
)

// withheld is v with the stub for every text in it; field is the key v is
// under.
func withheld(field string, v any) any {
	switch x := v.(type) {
	case string:
		if x == "" || shapeFields[field] && shapeValue.MatchString(x) {
			return x
		}
		return Withheld
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = withheld("", item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = withheld(k, item)
		}
		return out
	}
	return v
}

// Observer hears what Handle decided, for the journal.
type Observer interface {
	// Decided is called on every PreToolUse: d is the engine's decision,
	// sent what the host got.
	Decided(a core.Action, d core.Decision, sent core.Verdict)
	// Ran is called on every PostToolUse: the call went ahead.
	Ran(a core.Action)
}

// Handle answers one PreToolUse or PostToolUse event with the engine that
// engineFor builds for the event's directory, and tells obs, when not nil.
// Other events print nothing.
func Handle(h Protocol, ev Event, env []string, engineFor func(cwd string) (core.Engine, error), obs Observer) ([]byte, error) {
	if ev.HookEventName != "PreToolUse" && ev.HookEventName != "PostToolUse" {
		return nil, nil
	}
	e, err := engineFor(ev.Cwd)
	if err != nil {
		return nil, err
	}
	a := h.Action(ev, env)
	if ev.HookEventName == "PreToolUse" {
		d := e.Decide(a)
		if obs != nil {
			obs.Decided(a, d, h.Sent(d.Verdict))
		}
		return h.Pre(d)
	}
	if obs != nil {
		obs.Ran(a)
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
