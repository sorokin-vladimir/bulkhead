package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/config"
	"github.com/sorokin-vladimir/secret-guard/internal/install"
	"github.com/sorokin-vladimir/secret-guard/internal/native"
)

// sessionStart brings the host settings of a set-up project up to date with
// the current rules when a session starts, or tells the person what to run,
// as rules_update says. Its only output is one line for the person: nothing
// goes to the model, so the agent does not act on it.
func sessionStart(e env, host string, input []byte) (string, error) {
	var ev struct {
		Source string `json:"source"`
		Cwd    string `json:"cwd"`
	}
	if err := json.Unmarshal(input, &ev); err != nil {
		return "", fmt.Errorf("hook input is not JSON: %w", err)
	}
	if ev.Source != "startup" && ev.Source != "resume" {
		return "", nil
	}
	if ev.Cwd != "" {
		e.cwd = ev.Cwd
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	plan, err := native.Build(set)
	if err != nil {
		return "", err
	}
	write := cfg.RulesUpdate == config.RulesInstall
	var msg string
	switch host {
	case "claude":
		msg = syncClaude(set.Root(), plan, write)
	case "codex":
		msg = syncCodex(set.Root(), plan, write)
	}
	if msg == "" {
		return "", nil
	}
	out, err := json.Marshal(map[string]string{"systemMessage": msg})
	return string(out), err
}

func syncClaude(root string, plan native.Plan, write bool) string {
	rel := ".claude/settings.json"
	data, err := os.ReadFile(filepath.Join(root, rel))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		return "secret-guard: cannot read " + rel + ": " + err.Error()
	}
	missing, err := install.MissingClaude(data, plan)
	if err != nil {
		return "secret-guard: " + rel + " is not valid JSON; rules not checked"
	}
	if !install.HasHooks(data) {
		return ""
	}
	what := changes(len(missing), "rule", !install.HooksCurrent(data, "claude"))
	if what == "" {
		return ""
	}
	if !write {
		return fmt.Sprintf("secret-guard: %s needs %s; run secret-guard install --host claude", rel, what)
	}
	out, _, err := install.Claude(data, plan, install.LevelOf(data))
	if err == nil {
		err = rewrite(filepath.Join(root, rel), out)
	}
	if err != nil {
		return fmt.Sprintf("secret-guard: could not update %s (%v); run secret-guard install --host claude", rel, err)
	}
	return fmt.Sprintf("secret-guard updated %s: %s; review and commit it", rel, what)
}

// syncCodex rewrites only the profile in .codex/config.toml. A changed hook
// in .codex/hooks.json runs only after the person trusts it in /hooks, so
// that change is theirs to make.
func syncCodex(root string, plan native.Plan, write bool) string {
	hooksRel, configRel := ".codex/hooks.json", ".codex/config.toml"
	hooks, err := os.ReadFile(filepath.Join(root, hooksRel))
	if err != nil || !install.HasHooks(hooks) {
		return ""
	}
	var lines []string
	if data, err := os.ReadFile(filepath.Join(root, configRel)); err == nil {
		missing, ok, err := install.MissingCodex(data, plan)
		switch {
		case err != nil:
			lines = append(lines, "secret-guard: "+configRel+" is not valid TOML; rules not checked")
		case !ok || len(missing) == 0:
		case !write:
			lines = append(lines, fmt.Sprintf("secret-guard: %s needs %s; run secret-guard install --host codex", configRel, changes(len(missing), "path", false)))
		default:
			out, _, err := install.Codex(data, plan)
			if err == nil {
				err = rewrite(filepath.Join(root, configRel), out)
			}
			if err != nil {
				lines = append(lines, fmt.Sprintf("secret-guard: could not update %s (%v); run secret-guard install --host codex", configRel, err))
			} else {
				lines = append(lines, fmt.Sprintf("secret-guard updated %s: %s, from the next session; review and commit it", configRel, changes(len(missing), "path", false)))
			}
		}
	}
	if !install.HooksCurrent(hooks, "codex") {
		lines = append(lines, "secret-guard: "+hooksRel+" has outdated hooks; run secret-guard install --host codex, then trust them in /hooks")
	}
	return strings.Join(lines, " | ")
}

// changes names what a settings file lacks: "3 new rules", "updated hooks".
func changes(n int, noun string, hooks bool) string {
	var parts []string
	if n == 1 {
		parts = append(parts, "1 new "+noun)
	} else if n > 1 {
		parts = append(parts, fmt.Sprintf("%d new %ss", n, noun))
	}
	if hooks {
		parts = append(parts, "updated hooks")
	}
	return strings.Join(parts, " and ")
}

// rewrite replaces a settings file and keeps its permissions.
func rewrite(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, info.Mode().Perm())
}
