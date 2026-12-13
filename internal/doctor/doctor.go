// Package doctor checks that the protection is in place and does what it says:
// the hosts' read bans match the current rules, Codex reads the project
// config, the settings travel with the repository, and no secret sits where
// no rule reaches it.
package doctor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/secret-guard/internal/install"
	"github.com/sorokin-vladimir/secret-guard/internal/native"
	"github.com/sorokin-vladimir/secret-guard/internal/ojson"
	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

// Status of one check.
type Status int

// Statuses, from good to bad.
const (
	OK Status = iota
	Warn
	Fail
)

func (s Status) String() string {
	return [...]string{"ok", "warn", "fail"}[s]
}

// Check names.
const (
	CheckRules       = "rules"
	CheckClaude      = "claude"
	CheckCodex       = "codex"
	CheckCodexTrust  = "codex-trust"
	CheckCodexProbe  = "codex-probe"
	CheckHooks       = "hooks"
	CheckCommitted   = "committed"
	CheckUncovered   = "uncovered"
	CheckEnvironment = "environment"
)

// Finding is the result of one check.
type Finding struct {
	Status Status
	Check  string
	Detail string
}

// Env is everything the checks read.
type Env struct {
	Root      string
	CodexHome string
	Set       *rules.Set
	// Environ is the environment the agent would inherit, as KEY=VALUE.
	Environ []string
	// Tracked reports whether git tracks a path relative to Root; nil skips the check.
	Tracked func(rel string) bool
	// CodexProbe tries to read a file inside the Codex sandbox and reports
	// whether it could; nil skips the probe.
	CodexProbe func(rel string) (bool, error)
}

const maxListed = 5

// Run performs every check.
func Run(e Env) []Finding {
	plan, err := native.Build(e.Set)
	if err != nil {
		return []Finding{{Fail, CheckRules, err.Error()}}
	}
	files, err := native.Files(e.Root)
	if err != nil {
		return []Finding{{Fail, CheckRules, err.Error()}}
	}
	var out []Finding
	out = append(out, claude(e, plan))
	out = append(out, codex(e, plan, files)...)
	if f, ok := hooks(e); ok {
		out = append(out, f)
	}
	if f, ok := committed(e); ok {
		out = append(out, f)
	}
	out = append(out, uncovered(e, files), environment(e))
	return out
}

func claude(e Env, plan native.Plan) Finding {
	rel := filepath.Join(".claude", "settings.json")
	data, err := os.ReadFile(filepath.Join(e.Root, rel))
	if errors.Is(err, os.ErrNotExist) {
		return Finding{Warn, CheckClaude, "not set up: run secret-guard install --host claude"}
	}
	if err != nil {
		return Finding{Fail, CheckClaude, err.Error()}
	}
	v, err := ojson.Parse(data)
	if err != nil {
		return Finding{Fail, CheckClaude, ".claude/settings.json is not valid JSON"}
	}
	obj := v.(*ojson.Object)
	perms := obj.Child("permissions")
	var missing []string
	for _, want := range []struct {
		key   string
		rules []string
	}{{"deny", plan.Claude.Deny}, {"ask", plan.Claude.Ask}} {
		have := stringList(perms, want.key)
		for _, rule := range want.rules {
			if !slices.Contains(have, rule) {
				missing = append(missing, rule)
			}
		}
	}
	if len(missing) > 0 {
		return Finding{Fail, CheckClaude, fmt.Sprintf("%d rules missing in .claude/settings.json (%s): run secret-guard install --host claude",
			len(missing), list(missing))}
	}
	level := "default (permission rules; the sandbox is your choice)"
	sandbox := obj.Child("sandbox")
	if enabled, _ := sandbox.Get("enabled"); enabled == true {
		if unsandboxed, _ := sandbox.Get("allowUnsandboxedCommands"); unsandboxed == false {
			level = "strict (permission rules and the sandbox)"
		}
	}
	return Finding{OK, CheckClaude, fmt.Sprintf("%d rules in .claude/settings.json, level: %s", len(plan.Claude.Deny), level)}
}

func codex(e Env, plan native.Plan, files []string) []Finding {
	userConfig, _ := os.ReadFile(filepath.Join(e.CodexHome, "config.toml"))
	data, err := os.ReadFile(filepath.Join(e.Root, ".codex", "config.toml"))
	if errors.Is(err, os.ErrNotExist) || (err == nil && !strings.Contains(string(data), "default_permissions = \"secret-guard\"")) {
		if !install.Sandboxed(userConfig) {
			return []Finding{{Warn, CheckCodex, "Codex runs without a sandbox for you, so read bans cannot apply; secret-guard install --host codex --strict switches this project to the sandbox"}}
		}
		return []Finding{{Warn, CheckCodex, "not set up: run secret-guard install --host codex"}}
	}
	if err != nil {
		return []Finding{{Fail, CheckCodex, err.Error()}}
	}

	var cfg struct {
		Permissions map[string]struct {
			Filesystem map[string]any `toml:"filesystem"`
		} `toml:"permissions"`
	}
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return []Finding{{Fail, CheckCodex, ".codex/config.toml is not valid TOML"}}
	}
	roots, _ := cfg.Permissions["secret-guard"].Filesystem[":workspace_roots"].(map[string]any)
	var missing []string
	for _, entry := range plan.Codex {
		if roots[entry.Path] != entry.Access {
			missing = append(missing, entry.Path)
		}
	}
	var out []Finding
	if len(missing) > 0 {
		out = append(out, Finding{Fail, CheckCodex, fmt.Sprintf("%d paths missing in .codex/config.toml (%s): run secret-guard install --host codex",
			len(missing), list(missing))})
	} else {
		msg := fmt.Sprintf("%d paths in the secret-guard profile of .codex/config.toml", len(plan.Codex))
		if len(plan.SkippedForCodex) > 0 {
			msg += "; outside the project, only the hook holds " + list(plan.SkippedForCodex)
		}
		out = append(out, Finding{OK, CheckCodex, msg})
	}

	trusted := install.Trusted(userConfig, rootVariants(e.Root)...)
	if !trusted {
		out = append(out, Finding{Warn, CheckCodexTrust, "this project is not trusted in Codex: until it is, Codex ignores the project's .codex/config.toml and only your global settings apply"})
		return out
	}
	out = append(out, Finding{OK, CheckCodexTrust, "Codex trusts this project and reads its .codex/config.toml"})
	if e.CodexProbe != nil {
		out = append(out, probe(e, files))
	}
	return out
}

func probe(e Env, files []string) Finding {
	var targets []string
	for _, rel := range files {
		if _, ok := e.Set.Match(filepath.Join(e.Root, rel)); ok {
			targets = append(targets, rel)
		}
	}
	if len(targets) == 0 {
		return Finding{OK, CheckCodexProbe, "no protected files in the project to try"}
	}
	var readable []string
	for _, rel := range targets {
		ok, err := e.CodexProbe(rel)
		if err != nil {
			return Finding{Warn, CheckCodexProbe, "could not run the Codex sandbox: " + err.Error()}
		}
		if ok {
			readable = append(readable, rel)
		}
	}
	if len(readable) > 0 {
		return Finding{Fail, CheckCodexProbe, "readable inside the Codex sandbox: " + list(readable)}
	}
	return Finding{OK, CheckCodexProbe, fmt.Sprintf("the Codex sandbox refused to read every protected file in the project (%d)", len(targets))}
}

// hooks checks that each set-up host carries secret-guard's PreToolUse and
// PostToolUse hooks: at the default level they are the main protection.
func hooks(e Env) (Finding, bool) {
	files := []struct{ host, rel, flag string }{
		{"Claude Code", filepath.Join(".claude", "settings.json"), "claude"},
		{"Codex", filepath.Join(".codex", "hooks.json"), "codex"},
	}
	var present, missing, outdated []string
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(e.Root, f.rel))
		if err != nil {
			if f.flag == "codex" && fileExists(filepath.Join(e.Root, ".codex", "config.toml")) {
				missing = append(missing, f.host+" (run secret-guard install --host codex)")
			}
			continue
		}
		present = append(present, f.host)
		switch {
		case !install.HasHooks(data):
			missing = append(missing, f.host+" (run secret-guard install --host "+f.flag+")")
		case !install.HooksCurrent(data, f.flag):
			outdated = append(outdated, f.host+" (run secret-guard install --host "+f.flag+")")
		}
	}
	if len(missing) > 0 {
		return Finding{Fail, CheckHooks, "hooks missing for " + strings.Join(missing, ", ")}, true
	}
	if len(outdated) > 0 {
		return Finding{Fail, CheckHooks, "hooks are outdated, so they may not fail closed when secret-guard is missing, for " +
			strings.Join(outdated, ", ")}, true
	}
	if len(present) == 0 {
		return Finding{}, false
	}
	detail := "hooks in place for " + strings.Join(present, ", ")
	if slices.Contains(present, "Codex") {
		detail += "; Codex runs them only after you trust them in /hooks"
	}
	return Finding{OK, CheckHooks, detail}, true
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func committed(e Env) (Finding, bool) {
	if e.Tracked == nil {
		return Finding{}, false
	}
	var present, untracked []string
	for _, rel := range []string{".claude/settings.json", ".codex/config.toml", ".sorokin-skills.toml"} {
		if _, err := os.Stat(filepath.Join(e.Root, rel)); err != nil {
			continue
		}
		present = append(present, rel)
		if !e.Tracked(rel) {
			untracked = append(untracked, rel)
		}
	}
	if len(present) == 0 {
		return Finding{}, false
	}
	if len(untracked) > 0 {
		return Finding{Warn, CheckCommitted, "not committed, so other clones and git worktrees do not get the protection: " + strings.Join(untracked, ", ")}, true
	}
	return Finding{OK, CheckCommitted, "settings are committed"}, true
}

var secretLooking = regexp.MustCompile(`(?i)(^\.env(\..+)?$|secret|credential|token|password|\.(pem|key|p12|pfx)$)`)

func uncovered(e Env, files []string) Finding {
	var found []string
	for _, rel := range files {
		if !secretLooking.MatchString(filepath.Base(rel)) {
			continue
		}
		abs := filepath.Join(e.Root, rel)
		if _, ok := e.Set.Match(abs); ok || e.Set.Allowed(abs) {
			continue
		}
		found = append(found, rel)
	}
	if len(found) > 0 {
		return Finding{Warn, CheckUncovered, "look like secrets, but no rule protects them: " + list(found) + "; add them to protect in .sorokin-skills.toml"}
	}
	return Finding{OK, CheckUncovered, "no unprotected files that look like secrets"}
}

func environment(e Env) Finding {
	var names []string
	for _, kv := range e.Environ {
		name, _, _ := strings.Cut(kv, "=")
		if rules.SecretName.MatchString(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) > 0 {
		return Finding{Warn, CheckEnvironment, "an agent started from this shell inherits these variables, and env prints them: " +
			strings.Join(names, ", ") + "; the README shows how to keep them in the Keychain instead"}
	}
	return Finding{OK, CheckEnvironment, "no secret-looking environment variables"}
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

func list(items []string) string {
	if len(items) <= maxListed {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(items)-maxListed)
}

func rootVariants(root string) []string {
	out := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
		out = append(out, real)
	}
	return out
}
