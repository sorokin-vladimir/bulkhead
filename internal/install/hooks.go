package install

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/ojson"
)

// ourHook marks a hook command as bulkhead's, so a later install
// replaces it instead of adding a second one.
const ourHook = "bulkhead hook"

// Claude Code tools that read or write files or run commands.
const claudePreMatcher = "Bash|PowerShell|Monitor|Read|Grep|Glob|Edit|MultiEdit|Write|NotebookEdit"

// hookCommand fails closed when bulkhead is not on PATH. A missing command
// exits 127, which a host treats as a hook error and lets the call through:
// Codex always, and Claude Code builds without onFailure, such as the one a
// VS Code extension bundles. The wrapper answers exit 2, a refusal, instead.
// The text is the same in a project and in the person's own settings: Claude
// Code runs a hook of both once only while the commands are equal.
func hookCommand(host string) string {
	file := hookFiles[host]
	return `sh -c 'command -v bulkhead >/dev/null 2>&1 || { echo "bulkhead is not on PATH, so this call is refused. To install it: https://github.com/sorokin-vladimir/bulkhead. To do without it, the person takes its hooks out of ` +
		file + ` or ~/` + file + `" >&2; exit 2; }; exec bulkhead hook --host ` + host + `'`
}

// hookFiles are the files with the hooks, in a project and in the home folder.
var hookFiles = map[string]string{"claude": ".claude/settings.json", "codex": ".codex/hooks.json"}

var (
	claudeCommand = hookCommand("claude")
	codexCommand  = hookCommand("codex")
)

// SessionStart sources bulkhead needs, which are all of them: each names the
// project config entries that had no effect, and in Claude Code each may be a
// new session, whose shell has to be set up again. The rules are brought up
// to date only on startup and resume.
const (
	claudeStartMatcher = "startup|resume|clear|compact|fork"
	codexStartMatcher  = "^(startup|resume|clear|compact|fork)$"
)

// matchers are what each hook is called for, by host and event.
var matchers = map[string]map[string]string{
	"claude": {"PreToolUse": claudePreMatcher, "PostToolUse": "*", "SessionStart": claudeStartMatcher},
	"codex":  {"PreToolUse": "^(Bash|apply_patch)$", "PostToolUse": ".*", "SessionStart": codexStartMatcher},
}

// addClaudeHooks puts the PreToolUse, PostToolUse and SessionStart hooks into
// settings. A failing SessionStart hook must not block the session.
func addClaudeHooks(settings *ojson.Object) {
	hooks, on := settings.Child("hooks"), matchers["claude"]
	setGroup(hooks, "PreToolUse", on["PreToolUse"], claudeCommand, true)
	setGroup(hooks, "PostToolUse", on["PostToolUse"], claudeCommand, true)
	setGroup(hooks, "SessionStart", on["SessionStart"], claudeCommand, false)
}

// CodexHooks merges bulkhead's hooks into a Codex hooks.json. data may be empty.
func CodexHooks(data []byte) ([]byte, bool, error) {
	obj := ojson.NewObject()
	if len(strings.TrimSpace(string(data))) > 0 {
		v, err := ojson.Parse(data)
		if err != nil {
			return nil, false, fmt.Errorf("hooks file is not valid JSON: %w", err)
		}
		obj = v.(*ojson.Object)
	}
	hooks := obj.Child("hooks")
	for _, event := range []string{"PreToolUse", "PostToolUse", "SessionStart"} {
		setGroup(hooks, event, matchers["codex"][event], codexCommand, false)
	}
	out, err := ojson.Encode(obj)
	if err != nil {
		return nil, false, err
	}
	return out, string(out) != string(data), nil
}

// setGroup replaces bulkhead's matcher group for an event, or appends it,
// and leaves every other group as it is.
func setGroup(hooks *ojson.Object, event, matcher, command string, failClosed bool) {
	handler := ojson.NewObject()
	handler.Set("type", "command")
	handler.Set("command", command)
	if failClosed {
		handler.Set("onFailure", "block")
	}
	group := ojson.NewObject()
	group.Set("matcher", matcher)
	group.Set("hooks", []any{handler})

	var groups []any
	if v, ok := hooks.Get(event); ok {
		groups, _ = v.([]any)
	}
	var out []any
	placed := false
	for _, g := range groups {
		if isOurs(g) || runs(g, legacyHook) {
			if !placed {
				out = append(out, group)
				placed = true
			}
			continue
		}
		out = append(out, g)
	}
	if !placed {
		out = append(out, group)
	}
	hooks.Set(event, out)
}

// AnyHooks reports a hook of bulkhead in a settings or hooks file, whether the
// others are there or not.
func AnyHooks(data []byte) bool {
	return slices.ContainsFunc([]string{"PreToolUse", "PostToolUse", "SessionStart"},
		func(event string) bool { return hasOurGroup(data, event) })
}

// HasHooks reports whether a settings or hooks file carries bulkhead's
// PreToolUse and PostToolUse hooks.
func HasHooks(data []byte) bool {
	v, err := ojson.Parse(data)
	if err != nil {
		return false
	}
	hooks, _ := v.(*ojson.Object).Get("hooks")
	obj, ok := hooks.(*ojson.Object)
	if !ok {
		return false
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		if !ourGroupIn(obj, event) {
			return false
		}
	}
	return true
}

// hasOurGroup reports whether a settings or hooks file has a bulkhead
// group for event.
func hasOurGroup(data []byte, event string) bool {
	v, err := ojson.Parse(data)
	if err != nil {
		return false
	}
	hooks, _ := v.(*ojson.Object).Get("hooks")
	obj, ok := hooks.(*ojson.Object)
	return ok && ourGroupIn(obj, event)
}

func ourGroupIn(hooks *ojson.Object, event string) bool {
	groups, _ := hooks.Get(event)
	list, _ := groups.([]any)
	for _, g := range list {
		if isOurs(g) {
			return true
		}
	}
	return false
}

// HasLegacyHooks reports a secret-guard hook in a settings or hooks file.
func HasLegacyHooks(data []byte) bool {
	v, err := ojson.Parse(data)
	if err != nil {
		return false
	}
	obj, ok := v.(*ojson.Object)
	if !ok {
		return false
	}
	hooks, ok := obj.Path("hooks")
	if !ok {
		return false
	}
	for _, event := range []string{"PreToolUse", "PostToolUse", "SessionStart"} {
		groups, _ := hooks.Get(event)
		list, _ := groups.([]any)
		for _, g := range list {
			if runs(g, legacyHook) {
				return true
			}
		}
	}
	return false
}

// HooksCurrent reports whether a settings or hooks file has the SessionStart
// hook, and every bulkhead hook in it is called for the tools or sources and
// runs the command this version installs for host ("claude", "codex").
func HooksCurrent(data []byte, host string) bool {
	if !hasOurGroup(data, "SessionStart") {
		return false
	}
	v, err := ojson.Parse(data)
	if err != nil {
		return false
	}
	hooks, _ := v.(*ojson.Object).Get("hooks")
	obj, ok := hooks.(*ojson.Object)
	if !ok {
		return false
	}
	want := hookCommand(host)
	for _, event := range []string{"PreToolUse", "PostToolUse", "SessionStart"} {
		groups, _ := obj.Get(event)
		list, _ := groups.([]any)
		for _, g := range list {
			if !isOurs(g) {
				continue
			}
			if matcher, _ := g.(*ojson.Object).Get("matcher"); matcher != matchers[host][event] {
				return false
			}
			handlers, _ := g.(*ojson.Object).Get("hooks")
			list, _ := handlers.([]any)
			for _, h := range list {
				ho, ok := h.(*ojson.Object)
				if !ok {
					continue
				}
				if cmd, _ := ho.Get("command"); cmd != want {
					return false
				}
			}
		}
	}
	return true
}

func isOurs(group any) bool { return runs(group, ourHook) }
