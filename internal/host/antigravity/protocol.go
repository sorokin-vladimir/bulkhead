// Package antigravity is the adapter for Antigravity, Google's agent, whose
// CLI, app and IDE read the same hooks.json. Only the hooks protect there: its
// own rules know no globs and no project.
package antigravity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
)

// Name is the host's name in flags and log file names.
const Name = "antigravity"

// event is what Antigravity writes to a hook's stdin.
type event struct {
	HookEventName  string   `json:"hookEventName"`
	ConversationID string   `json:"conversationId"`
	Cwd            string   `json:"cwd"`
	WorkspacePaths []string `json:"workspacePaths"`
	ToolCall       struct {
		ID   string         `json:"id"`
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
	Result string `json:"result"`
	Error  string `json:"error"`
	// LastUserInput is the last message of the person.
	LastUserInput string `json:"lastUserInput"`
}

// beforeModel is the event before each call of the model. It is the only one
// that comes between a message and the model.
const beforeModel = "PreInvocation"

// Name implements host.Protocol.
func (Adapter) Name() string { return Name }

// Parse implements host.Protocol.
func (Adapter) Parse(input []byte) (host.Event, error) {
	var in event
	if err := json.Unmarshal(input, &in); err != nil {
		return host.Event{}, fmt.Errorf("hook input is not JSON: %w", err)
	}
	if in.HookEventName == "" {
		return host.Event{}, errors.New("the hook input names no event")
	}
	ev := host.Event{
		HookEventName: in.HookEventName,
		SessionID:     in.ConversationID,
		ToolName:      in.ToolCall.Name,
		ToolInput:     in.ToolCall.Args,
		ToolUseID:     in.ToolCall.ID,
		Cwd:           in.Cwd,
	}
	if ev.Cwd == "" && len(in.WorkspacePaths) > 0 {
		ev.Cwd = in.WorkspacePaths[0]
	}
	switch in.HookEventName {
	case "SessionStart":
		// It fires for a new conversation only.
		ev.Source = "startup"
	case beforeModel:
		ev.HookEventName, ev.Prompt = host.PromptEvent, in.LastUserInput
	}
	if in.Result != "" || in.Error != "" {
		ev.ToolResponse = map[string]any{"result": in.Result, "error": in.Error}
	}
	return ev.InDirectory()
}

// Action implements host.Protocol.
func (Adapter) Action(ev host.Event, env []string) core.Action {
	a := core.Action{Tool: ev.ToolName, Cwd: ev.Cwd, Env: env, SessionID: ev.SessionID}
	str := func(key string) string { s, _ := ev.ToolInput[key].(string); return s }
	file := func(kind core.Kind, written string) {
		a.Kind = kind
		if p := str("Path"); p != "" {
			a.Paths = []string{p}
		}
		if written != "" {
			a.Written = []string{written}
		}
	}
	switch ev.ToolName {
	case "run_command":
		a.Kind, a.Command = core.Command, str("CommandLine")
	case "manage_task":
		// What goes into a running shell is a command as well.
		if str("Action") == "send_input" {
			a.Kind, a.Command = core.Command, strings.TrimSpace(str("Input"))
		}
	case "read_file":
		file(core.Read, "")
	case "write_file":
		file(core.Write, str("Content"))
	case "edit_file":
		file(core.Write, str("Replacement"))
	}
	return a
}

// Sent implements host.Protocol: the host takes every verdict.
func (Adapter) Sent(v core.Verdict) core.Verdict { return v }

// Pre implements host.Protocol. An ask goes out as force_ask: a plain one is
// answered by an earlier "Always allow", and a rule asks every time.
func (a Adapter) Pre(d core.Decision) ([]byte, error) {
	decision := ""
	switch d.Verdict {
	case core.Allow:
		return a.Nothing(), nil
	case core.Ask:
		decision = "force_ask"
	default:
		decision = "deny"
	}
	return json.Marshal(map[string]string{"decision": decision, "reason": d.Reason})
}

// Post implements host.Protocol. The error of a failed call has no field of
// its own in the answer, so it follows the result.
func (a Adapter) Post(out any, changed bool) ([]byte, error) {
	if !changed {
		return a.Nothing(), nil
	}
	parts, _ := out.(map[string]any)
	result, _ := parts["result"].(string)
	failure, _ := parts["error"].(string)
	if result != "" && failure != "" {
		result += "\n"
	}
	return overwrite(result + failure)
}

// Withhold implements host.Protocol.
func (Adapter) Withhold(any) ([]byte, error) { return overwrite(host.Withheld) }

func overwrite(text string) ([]byte, error) {
	return json.Marshal(map[string]string{"overwriteResult": text})
}

// Nothing implements host.Protocol: no output at all counts as a failure.
func (Adapter) Nothing() []byte { return []byte("{}") }

// Message implements host.Protocol. There is no way to tell the person alone:
// a message goes to the model, or marks the turn as failed.
func (a Adapter) Message([]string) ([]byte, error) { return a.Nothing(), nil }

// HoldBack implements host.Protocol: the turn ends before the model is called.
// Whether the message then leaves the history is not documented.
func (Adapter) HoldBack(reason string) ([]byte, error) {
	reason += "\nStart a new conversation for it: this one may keep the message and send it along with your next"
	return json.Marshal(map[string]any{
		"injectSteps":         []any{map[string]any{"errorMessage": map[string]string{"userMessage": reason}}},
		"terminationBehavior": "terminate",
	})
}

// Refuse implements host.Protocol. The host runs the call when a hook fails,
// whatever its exit code, so a failure has to be put as an answer. When the
// event is not known, the answer fits both.
func (Adapter) Refuse(eventName string, err error) []byte {
	answer := map[string]string{}
	if eventName != "PostToolUse" {
		answer["decision"] = "deny"
		answer["reason"] = "bulkhead could not check this call, so it is refused: " + err.Error() + ". Ask the person to run bulkhead doctor"
	}
	if eventName != "PreToolUse" {
		answer["overwriteResult"] = host.Withheld
	}
	if eventName == "SessionStart" {
		return nil
	}
	out, _ := json.Marshal(answer)
	return out
}
