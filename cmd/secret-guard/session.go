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
	missing, err := install.MissingClaude(data, plan.Claude)
	if err != nil {
		return "secret-guard: " + rel + " is not valid JSON; rules not checked"
	}
	if !install.HasHooks(data) {
		return ""
	}
	level := install.LevelOf(data)
	shared := changes(len(missing), "rule", len(install.Misplaced(data, plan)), !install.HooksCurrent(data, "claude"))
	local, own, err := localMissing(root, plan)
	if err != nil {
		return "secret-guard: " + localRel + " is not valid JSON; rules not checked"
	}
	mine := changes(len(own), "rule", 0, false)
	if shared == "" && mine == "" {
		return ""
	}
	if !write {
		var needs []string
		if shared != "" {
			needs = append(needs, rel+" needs "+shared)
		}
		if mine != "" {
			needs = append(needs, localRel+" needs "+mine)
		}
		return "secret-guard: " + strings.Join(needs, ", ") + "; run secret-guard install --host claude"
	}
	var done []string
	if shared != "" {
		out, _, err := install.Claude(data, plan, level)
		if err == nil {
			err = writeSettings(filepath.Join(root, rel), out)
		}
		if err != nil {
			return fmt.Sprintf("secret-guard: could not update %s (%v); run secret-guard install --host claude", rel, err)
		}
		done = append(done, rel+" ("+shared+"; review and commit it)")
	}
	if mine != "" {
		note, ok := keepLocalOut(root)
		if !ok {
			if len(done) > 0 {
				return "secret-guard updated " + done[0] + "; " + note
			}
			return "secret-guard: " + note
		}
		out, _, err := install.ClaudeLocal(local, plan, level)
		if err == nil {
			err = writeSettings(filepath.Join(root, localRel), out)
		}
		if err != nil {
			return fmt.Sprintf("secret-guard: could not update %s (%v); run secret-guard install --host claude", localRel, err)
		}
		done = append(done, localRel+" ("+mine+")")
	}
	return "secret-guard updated " + strings.Join(done, " and ")
}

// localMissing reads the local settings file and lists the personal rules it
// lacks. A missing file lacks them all.
func localMissing(root string, plan native.Plan) (data []byte, missing []string, err error) {
	if len(plan.Local.Deny) == 0 {
		return nil, nil, nil
	}
	data, err = os.ReadFile(filepath.Join(root, localRel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, plan.Local.Deny, nil
	}
	if err != nil {
		return nil, nil, err
	}
	missing, err = install.MissingClaude(data, plan.Local)
	return data, missing, err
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
			lines = append(lines, fmt.Sprintf("secret-guard: %s needs %s; run secret-guard install --host codex", configRel, changes(len(missing), "path", 0, false)))
		default:
			out, _, err := install.Codex(data, plan)
			if err == nil {
				err = writeSettings(filepath.Join(root, configRel), out)
			}
			if err != nil {
				lines = append(lines, fmt.Sprintf("secret-guard: could not update %s (%v); run secret-guard install --host codex", configRel, err))
			} else {
				lines = append(lines, fmt.Sprintf("secret-guard updated %s: %s, from the next session; review and commit it", configRel, changes(len(missing), "path", 0, false)))
			}
		}
	}
	if !install.HooksCurrent(hooks, "codex") {
		lines = append(lines, "secret-guard: "+hooksRel+" has outdated hooks; run secret-guard install --host codex, then trust them in /hooks")
	}
	return strings.Join(lines, " | ")
}

// changes names what a settings file lacks: "3 new rules", "1 rule moved
// out", "updated hooks".
func changes(n int, noun string, moved int, hooks bool) string {
	var parts []string
	if n > 0 {
		parts = append(parts, count(n, "new "+noun))
	}
	if moved > 0 {
		parts = append(parts, count(moved, noun)+" moved out")
	}
	if hooks {
		parts = append(parts, "updated hooks")
	}
	return strings.Join(parts, " and ")
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// writeSettings replaces a settings file, keeping its permissions, or creates
// it.
func writeSettings(path string, data []byte) error {
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}
