package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/secret-guard/internal/keys"
)

// Host is the agent host whose hook protocol is spoken.
type Host int

// Supported hosts.
const (
	Claude Host = iota
	Codex
)

// Event is the part of a hook's stdin JSON that secret-guard reads. Claude
// Code and Codex share these field names.
type Event struct {
	HookEventName string         `json:"hook_event_name"`
	ToolName      string         `json:"tool_name"`
	ToolInput     map[string]any `json:"tool_input"`
	ToolResponse  any            `json:"tool_response"`
	Cwd           string         `json:"cwd"`
}

// Handle reads one hook event and returns what to print on stdout: nothing
// when the call may go ahead unchanged. newContext loads the rules for the
// directory the agent works in.
func Handle(host Host, input []byte, newContext func(cwd string) (Context, error)) ([]byte, error) {
	var ev Event
	if err := json.Unmarshal(input, &ev); err != nil {
		return nil, fmt.Errorf("hook input is not JSON: %w", err)
	}
	cwd := ev.Cwd
	if cwd == "" {
		var err error
		if cwd, err = os.Getwd(); err != nil {
			return nil, err
		}
	}
	c, err := newContext(cwd)
	if err != nil {
		return nil, err
	}
	switch ev.HookEventName {
	case "PreToolUse":
		d := c.pre(ev)
		if !d.Deny {
			return nil, nil
		}
		return json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": d.Reason,
		}})
	case "PostToolUse":
		return c.post(host, ev)
	}
	return nil, nil
}

func (c Context) pre(ev Event) Decision {
	str := func(key string) string { s, _ := ev.ToolInput[key].(string); return s }
	switch ev.ToolName {
	case "Bash", "PowerShell":
		cmd := str("command")
		if file, ok := keysCall(cmd); ok {
			return c.keys(file)
		}
		return Command(cmd, c)
	case "Read", "NotebookRead":
		return c.path(str("file_path"))
	case "Grep", "Glob":
		return c.path(str("path"))
	case "Edit", "Write", "NotebookEdit", "MultiEdit":
		return c.editPath(str("file_path"))
	case "apply_patch":
		for _, v := range ev.ToolInput {
			if s, ok := v.(string); ok {
				for _, m := range patchFile.FindAllStringSubmatch(s, -1) {
					if d := c.editPath(strings.TrimSpace(m[1])); d.Deny {
						return d
					}
				}
			}
		}
	}
	return Decision{}
}

var patchFile = regexp.MustCompile(`(?m)^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$`)

// keysCall recognises `secret-guard keys FILE`: inside a sandbox the command
// itself cannot read FILE, so the hook, which runs outside it, answers.
func keysCall(cmd string) (string, bool) {
	file, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	if err != nil || len(file.Stmts) != 1 {
		return "", false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 3 {
		return "", false
	}
	var words []string
	for _, w := range call.Args {
		s, ok := literal(w)
		if !ok {
			return "", false
		}
		words = append(words, s)
	}
	if commandName(words[0]) != "secret-guard" || words[1] != "keys" {
		return "", false
	}
	return words[2], true
}

// keys denies the call and hands back the key list as the reason.
func (c Context) keys(file string) Decision {
	data, err := os.ReadFile(c.abs(file))
	if err != nil {
		return Decision{Deny: true, Reason: "secret-guard keys: " + err.Error()}
	}
	list, err := keys.Parse(file, data)
	if err != nil {
		return Decision{Deny: true, Reason: fmt.Sprintf("secret-guard keys %s: %v", file, err)}
	}
	return Decision{Deny: true, Reason: fmt.Sprintf("secret-guard answered this from outside the sandbox; keys in %s, values withheld:\n%s",
		file, keys.Render(list))}
}

func (c Context) post(host Host, ev Event) ([]byte, error) {
	if ev.ToolResponse == nil {
		return nil, nil
	}
	fromFiles, err := Secrets(c.Set)
	if err != nil {
		return nil, err
	}
	secrets := allSecrets(fromFiles, EnvSecrets(c.Environ))
	if len(secrets) == 0 {
		return nil, nil
	}
	masked, changed := MaskValue(ev.ToolResponse, secrets)
	if !changed {
		return nil, nil
	}
	if host == Claude {
		return json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName":     "PostToolUse",
			"updatedToolOutput": masked,
		}})
	}
	// Codex cannot replace a result in place; blocking with a reason puts
	// the masked output where the result would have been.
	text, ok := masked.(string)
	if !ok {
		b, err := json.Marshal(masked)
		if err != nil {
			return nil, err
		}
		text = string(b)
	}
	return json.Marshal(map[string]any{
		"decision": "block",
		"reason":   "Tool output, with secret values masked by secret-guard:\n" + text,
	})
}
