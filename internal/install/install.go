// Package install writes a native.Plan into the hosts' config files. It never
// drops what is already there: Claude Code settings are merged key by key,
// and the Codex profile lives in one marked block that is replaced whole.
package install

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/bulkhead/internal/native"
	"github.com/sorokin-vladimir/bulkhead/internal/ojson"
)

// Level is how far install goes.
type Level int

// Protection levels.
const (
	// Default adds protection without changing how the agent works: the
	// user's sandbox choice stays as it is.
	Default Level = iota
	// Strict also turns the Claude Code sandbox on and forces the Codex
	// profile, at the cost of network prompts and tools that need exceptions.
	Strict
)

// Claude merges plan into a Claude Code settings.json, the committed file.
// Personal rules that an earlier version wrote there move out: they belong
// in the local file. data may be empty.
func Claude(data []byte, plan native.Plan, level Level) ([]byte, bool, error) {
	obj, err := settingsObject(data)
	if err != nil {
		return nil, false, err
	}
	obj.Child("permissions").AddStrings("deny", plan.Claude.Deny)
	obj.Child("permissions").AddStrings("ask", plan.Claude.Ask)
	obj.Child("permissions").RemoveStrings("deny", plan.Local.Deny)
	if fsys, ok := obj.Path("sandbox", "filesystem"); ok {
		fsys.RemoveStrings("denyWrite", plan.Local.DenyWrite)
	}
	addClaudeHooks(obj)
	if level == Strict {
		sandbox := obj.Child("sandbox")
		sandbox.Set("enabled", true)
		sandbox.Set("allowUnsandboxedCommands", false)
		sandbox.Child("filesystem").AddStrings("denyWrite", plan.Claude.DenyWrite)
	}
	return encode(obj, data)
}

// ClaudeLocal merges the personal rules of plan into a Claude Code
// settings.local.json, which stays out of the repository. The sandbox itself
// is switched on by the committed file. data may be empty.
func ClaudeLocal(data []byte, plan native.Plan, level Level) ([]byte, bool, error) {
	obj, err := settingsObject(data)
	if err != nil {
		return nil, false, err
	}
	obj.Child("permissions").AddStrings("deny", plan.Local.Deny)
	if level == Strict && len(plan.Local.DenyWrite) > 0 {
		obj.Child("sandbox").Child("filesystem").AddStrings("denyWrite", plan.Local.DenyWrite)
	}
	return encode(obj, data)
}

func settingsObject(data []byte) (*ojson.Object, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return ojson.NewObject(), nil
	}
	v, err := ojson.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("settings are not valid JSON: %w", err)
	}
	obj, ok := v.(*ojson.Object)
	if !ok {
		return nil, fmt.Errorf("settings are not a JSON object")
	}
	return obj, nil
}

func encode(obj *ojson.Object, before []byte) ([]byte, bool, error) {
	out, err := ojson.Encode(obj)
	if err != nil {
		return nil, false, err
	}
	return out, string(out) != string(before), nil
}

// The marked block bulkhead owns in a Codex config.toml.
const (
	blockBegin  = "# >>> bulkhead: managed block, edits are overwritten >>>"
	blockEnd    = "# <<< bulkhead <<<"
	profileName = "bulkhead"
)

// Codex writes plan as a permission profile at the top of a Codex config.toml,
// replacing an earlier bulkhead block. data may be empty.
func Codex(data []byte, plan native.Plan) ([]byte, bool, error) {
	rest, err := withoutBlock(string(data))
	if err != nil {
		return nil, false, err
	}
	if err := checkConflicts(rest); err != nil {
		return nil, false, err
	}
	out := block(plan)
	if trimmed := strings.TrimLeft(rest, "\n"); trimmed != "" {
		out += "\n" + trimmed
	}
	var check map[string]any
	if _, err := toml.Decode(out, &check); err != nil {
		return nil, false, fmt.Errorf("the merged config would not be valid TOML: %w", err)
	}
	return []byte(out), out != string(data), nil
}

func block(plan native.Plan) string {
	var b strings.Builder
	b.WriteString(blockBegin + "\n")
	fmt.Fprintf(&b, "default_permissions = %q\n\n", profileName)
	fmt.Fprintf(&b, "[permissions.%s]\n", profileName)
	b.WriteString("extends = \":workspace\"\n\n")
	fmt.Fprintf(&b, "[permissions.%s.filesystem.\":workspace_roots\"]\n", profileName)
	seen := map[native.Entry]bool{}
	for _, e := range plan.Codex {
		if seen[e] {
			continue
		}
		seen[e] = true
		fmt.Fprintf(&b, "%s = %s\n", strconv.Quote(e.Path), strconv.Quote(e.Access))
	}
	b.WriteString(blockEnd + "\n")
	return b.String()
}

// The block secret-guard, which bulkhead grew out of, wrote. Install replaces
// it: two profiles cannot both be the default.
const (
	legacyBlockBegin = "# >>> secret-guard: managed block, edits are overwritten >>>"
	legacyBlockEnd   = "# <<< secret-guard <<<"
)

// withoutBlock drops bulkhead's block and secret-guard's from a Codex config.
func withoutBlock(s string) (string, error) {
	for _, m := range [][2]string{{blockBegin, blockEnd}, {legacyBlockBegin, legacyBlockEnd}} {
		start := strings.Index(s, m[0])
		if start < 0 {
			continue
		}
		end := strings.Index(s[start:], m[1])
		if end < 0 {
			return "", fmt.Errorf("the block %q has no end marker; fix the file by hand", m[0])
		}
		end += start + len(m[1])
		if end < len(s) && s[end] == '\n' {
			end++
		}
		s = s[:start] + s[end:]
	}
	return s, nil
}

// HasLegacyBlock reports secret-guard's block in a Codex config.
func HasLegacyBlock(config []byte) bool {
	return strings.Contains(string(config), legacyBlockBegin)
}

// checkConflicts refuses a config that already picks its own sandbox policy:
// two policies cannot both apply, and silently replacing one is worse.
func checkConflicts(rest string) error {
	var cfg map[string]any
	if _, err := toml.Decode(rest, &cfg); err != nil {
		return fmt.Errorf("config is not valid TOML: %w", err)
	}
	for _, key := range []string{"default_permissions", "sandbox_mode", "sandbox_workspace_write"} {
		if _, ok := cfg[key]; ok {
			return fmt.Errorf("config already sets %s; bulkhead needs its own permission profile, remove it or merge by hand", key)
		}
	}
	if perms, ok := cfg["permissions"].(map[string]any); ok {
		if _, ok := perms[profileName]; ok {
			return fmt.Errorf("config already defines [permissions.%s] outside the managed block", profileName)
		}
	}
	return nil
}

// Sandboxed reports whether a Codex user config leaves the sandbox on, which
// is the Codex default. A read ban in a permission profile needs it.
func Sandboxed(userConfig []byte) bool {
	var cfg struct {
		SandboxMode        string `toml:"sandbox_mode"`
		DefaultPermissions string `toml:"default_permissions"`
	}
	if _, err := toml.Decode(string(userConfig), &cfg); err != nil {
		return true
	}
	return cfg.SandboxMode != "danger-full-access" && cfg.DefaultPermissions != ":danger-full-access"
}

// Trusted reports whether a Codex user config marks root as a trusted project.
// Without trust Codex ignores the project's .codex/config.toml.
func Trusted(userConfig []byte, roots ...string) bool {
	var cfg struct {
		Projects map[string]struct {
			TrustLevel string `toml:"trust_level"`
		} `toml:"projects"`
	}
	if _, err := toml.Decode(string(userConfig), &cfg); err != nil {
		return false
	}
	return slices.ContainsFunc(roots, func(root string) bool {
		return cfg.Projects[root].TrustLevel == "trusted"
	})
}
