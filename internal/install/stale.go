package install

import (
	"fmt"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/bulkhead/internal/native"
	"github.com/sorokin-vladimir/bulkhead/internal/ojson"
)

// LevelOf tells the level a Claude Code settings file was installed at: strict
// when the sandbox is on and commands may not leave it.
func LevelOf(settings []byte) Level {
	v, err := ojson.Parse(settings)
	if err != nil {
		return Default
	}
	obj, ok := v.(*ojson.Object)
	if !ok {
		return Default
	}
	sandbox := obj.Child("sandbox")
	enabled, _ := sandbox.Get("enabled")
	unsandboxed, _ := sandbox.Get("allowUnsandboxedCommands")
	if enabled == true && unsandboxed == false {
		return Strict
	}
	return Default
}

// Misplaced lists the personal rules of plan that the committed settings
// file still holds, so install moves them to the local file.
func Misplaced(settings []byte, plan native.Plan) []string {
	v, err := ojson.Parse(settings)
	if err != nil {
		return nil
	}
	obj, ok := v.(*ojson.Object)
	if !ok {
		return nil
	}
	perms, ok := obj.Path("permissions")
	if !ok {
		return nil
	}
	have := stringList(perms, "deny")
	var out []string
	for _, rule := range plan.Local.Deny {
		if slices.Contains(have, rule) {
			out = append(out, rule)
		}
	}
	return out
}

// MissingClaude lists the deny and ask rules of want that a Claude Code
// settings file lacks, in order.
func MissingClaude(settings []byte, want native.Claude) ([]string, error) {
	v, err := ojson.Parse(settings)
	if err != nil {
		return nil, fmt.Errorf("settings are not valid JSON: %w", err)
	}
	obj, ok := v.(*ojson.Object)
	if !ok {
		return nil, fmt.Errorf("settings are not a JSON object")
	}
	perms := obj.Child("permissions")
	var missing []string
	for _, list := range []struct {
		key   string
		rules []string
	}{{"deny", want.Deny}, {"ask", want.Ask}} {
		have := stringList(perms, list.key)
		for _, rule := range list.rules {
			if !slices.Contains(have, rule) && !slices.Contains(missing, rule) {
				missing = append(missing, rule)
			}
		}
	}
	return missing, nil
}

// MissingCodex lists the paths of plan that the bulkhead profile in a
// project's Codex config.toml lacks or gives another access. ok is false when
// the config holds no bulkhead profile.
func MissingCodex(config []byte, plan native.Plan) (missing []string, ok bool, err error) {
	var cfg struct {
		DefaultPermissions string `toml:"default_permissions"`
		Permissions        map[string]struct {
			Filesystem map[string]any `toml:"filesystem"`
		} `toml:"permissions"`
	}
	if _, err := toml.Decode(string(config), &cfg); err != nil {
		return nil, false, fmt.Errorf("config is not valid TOML: %w", err)
	}
	if cfg.DefaultPermissions != profileName {
		return nil, false, nil
	}
	roots, _ := cfg.Permissions[profileName].Filesystem[":workspace_roots"].(map[string]any)
	for _, entry := range plan.Codex {
		if roots[entry.Path] != entry.Access && !slices.Contains(missing, entry.Path) {
			missing = append(missing, entry.Path)
		}
	}
	return missing, true, nil
}

// StaleCodex lists the paths bulkhead's blocks in a project's Codex config.toml
// hold that plan no longer has, sorted. Only the blocks are read: what stands
// outside them is the person's.
func StaleCodex(config []byte, plan native.Plan) ([]string, error) {
	_, blocks, err := cutBlocks(string(config), blockBegin, blockEnd)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Permissions map[string]struct {
			Filesystem map[string]any `toml:"filesystem"`
		} `toml:"permissions"`
	}
	if _, err := toml.Decode(strings.Join(blocks, ""), &cfg); err != nil {
		return nil, fmt.Errorf("the bulkhead blocks are not valid TOML: %w", err)
	}
	roots, _ := cfg.Permissions[profileName].Filesystem[":workspace_roots"].(map[string]any)
	var stale []string
	for path := range roots {
		if !slices.ContainsFunc(plan.Codex, func(e native.Entry) bool { return e.Path == path }) {
			stale = append(stale, path)
		}
	}
	slices.Sort(stale)
	return stale, nil
}

// OneBlock reports a Codex config in the layout of earlier builds: one block
// at the top, whose last table takes in the person's own keys below it.
func OneBlock(config []byte) bool {
	_, blocks, err := cutBlocks(string(config), blockBegin, blockEnd)
	return err == nil && len(blocks) == 1
}

func stringList(obj *ojson.Object, key string) []string {
	v, _ := obj.Get(key)
	arr, _ := v.([]any)
	var out []string
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
