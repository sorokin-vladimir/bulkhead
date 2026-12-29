// Package install writes a native.Plan into the hosts' config files. It never
// drops what is already there: Claude Code settings are merged key by key,
// and the Codex profile lives in marked blocks that are replaced whole.
package install

import (
	"errors"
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

// The markers of the two blocks bulkhead owns in a Codex config.toml. The key
// that picks the profile stands at the top, before any table, and the profile
// at the end: a key below a table belongs to that table in TOML, so a profile
// above the person's settings would take them in.
const (
	blockBegin  = "# >>> bulkhead: managed block, edits are overwritten >>>"
	blockEnd    = "# <<< bulkhead <<<"
	profileName = "bulkhead"
)

// Codex writes plan as a permission profile into a Codex config.toml, around
// the person's settings, replacing earlier bulkhead blocks. data may be empty.
func Codex(data []byte, plan native.Plan) ([]byte, bool, error) {
	rest, err := withoutBlocks(string(data))
	if err != nil {
		return nil, false, err
	}
	if err := checkConflicts(rest); err != nil {
		return nil, false, err
	}
	out := block(fmt.Sprintf("default_permissions = %q\n", profileName)) + "\n"
	if own := strings.Trim(rest, "\n"); own != "" {
		out += own + "\n\n"
	}
	out += block(profile(plan))
	var check map[string]any
	if _, err := toml.Decode(out, &check); err != nil {
		return nil, false, fmt.Errorf("the merged config would not be valid TOML: %w", err)
	}
	return []byte(out), out != string(data), nil
}

func block(text string) string {
	return blockBegin + "\n" + text + blockEnd + "\n"
}

func profile(plan native.Plan) string {
	var b strings.Builder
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
	return b.String()
}

// The block secret-guard, which bulkhead grew out of, wrote. Install replaces
// it: two profiles cannot both be the default.
const (
	legacyBlockBegin = "# >>> secret-guard: managed block, edits are overwritten >>>"
	legacyBlockEnd   = "# <<< secret-guard <<<"
)

// withoutBlocks drops bulkhead's blocks and secret-guard's from a Codex config.
func withoutBlocks(s string) (string, error) {
	rest, _, err := cutBlocks(s, blockBegin, blockEnd)
	if err != nil {
		return "", err
	}
	rest, _, err = cutBlocks(rest, legacyBlockBegin, legacyBlockEnd)
	return rest, err
}

// cutBlocks splits s into the text of the blocks between begin and end and
// the rest. A block without its own end is an error: going on to the end of
// the next one would take in what the person wrote between them.
func cutBlocks(s, begin, end string) (rest string, blocks []string, err error) {
	for {
		before, after, ok := strings.Cut(s, begin)
		rest += before
		if !ok {
			return rest, blocks, nil
		}
		text, after, ok := strings.Cut(after, end)
		if !ok || strings.Contains(text, begin) {
			return "", nil, errors.New("a managed block has no end marker; fix the file by hand")
		}
		blocks = append(blocks, text)
		s = strings.TrimPrefix(after, "\n")
	}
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

// HasBlock reports a block of bulkhead in a Codex config.
func HasBlock(config []byte) bool { return strings.Contains(string(config), blockBegin) }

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
