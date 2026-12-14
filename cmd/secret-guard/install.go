package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/config"
	"github.com/sorokin-vladimir/secret-guard/internal/install"
	"github.com/sorokin-vladimir/secret-guard/internal/native"
)

// target is one file install writes and how to merge into it.
type target struct {
	rel   string
	merge func([]byte) ([]byte, bool, error)
}

// installCmd writes the host's read bans and hooks for the current project.
func installCmd(args []string, e env) (string, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	host := fs.String("host", "", "claude or codex")
	strict := fs.Bool("strict", false, "also turn the sandbox on, which changes how the agent works")
	dryRun := fs.Bool("dry-run", false, "show what would be written, write nothing")
	rulesUpdate := fs.String("rules-update", "", "install or report: what a session start does when rules are missing")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if *host != "claude" && *host != "codex" {
		return "", errors.New("install needs --host claude or --host codex")
	}
	if *rulesUpdate != "" && *rulesUpdate != config.RulesInstall && *rulesUpdate != config.RulesReport {
		return "", fmt.Errorf("--rules-update is %q, want %s or %s", *rulesUpdate, config.RulesInstall, config.RulesReport)
	}
	level := install.Default
	if *strict {
		level = install.Strict
	}

	set, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	plan, err := native.Build(set)
	if err != nil {
		return "", err
	}
	root := set.Root()
	var report strings.Builder
	if !*dryRun {
		if err := chooseRulesUpdate(e, cfg, *rulesUpdate, &report); err != nil {
			return "", err
		}
	}
	var targets []target
	var userConfig []byte

	switch *host {
	case "claude":
		targets = append(targets, target{filepath.Join(".claude", "settings.json"),
			func(data []byte) ([]byte, bool, error) { return install.Claude(data, plan, level) }})
		if len(plan.Local.Deny) > 0 {
			ok := true
			if !*dryRun {
				var note string
				if note, ok = keepLocalOut(root); note != "" {
					report.WriteString(note + "\n")
				}
			}
			if ok {
				targets = append(targets, target{filepath.FromSlash(localRel),
					func(data []byte) ([]byte, bool, error) { return install.ClaudeLocal(data, plan, level) }})
			}
		}
	case "codex":
		userConfig, _ = os.ReadFile(filepath.Join(e.codexHome, "config.toml"))
		if level == install.Default && !install.Sandboxed(userConfig) {
			report.WriteString("Codex runs without a sandbox for you, so the read ban is skipped and your mode stays as it is; hooks still protect. Use --strict to switch this project to the sandbox\n")
		} else {
			targets = append(targets, target{filepath.Join(".codex", "config.toml"),
				func(data []byte) ([]byte, bool, error) { return install.Codex(data, plan) }})
		}
		targets = append(targets, target{filepath.Join(".codex", "hooks.json"), install.CodexHooks})
	}

	for _, t := range targets {
		if err := apply(root, t, *dryRun, &report); err != nil {
			return "", err
		}
	}
	for _, x := range plan.Expanded {
		fmt.Fprintf(&report, "%q covers an allowed file, so it went in as the files it protects now (%s); run install again when such files are added\n",
			x.Pattern, strings.Join(x.Files, ", "))
	}
	if *host == "codex" {
		reportCodex(&report, plan, root, userConfig)
	}
	return report.String(), nil
}

func apply(root string, t target, dryRun bool, report *strings.Builder) error {
	path := filepath.Join(root, t.rel)
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out, changed, err := t.merge(current)
	if err != nil {
		return fmt.Errorf("%s: %w", t.rel, err)
	}
	shown := filepath.ToSlash(t.rel)
	switch {
	case !changed:
		fmt.Fprintf(report, "%s is up to date\n", shown)
	case dryRun:
		fmt.Fprintf(report, "would write %s:\n\n%s\n", shown, out)
	default:
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(report, "wrote %s\n", shown)
	}
	return nil
}

const rulesUpdateQuestion = `When a secret-guard upgrade or a config change adds rules, should
secret-guard write them into the project settings at session start?
  [Y] yes, write them and tell me (install)
  [n] no, only tell me what to run (report)
> `

// chooseRulesUpdate saves the rules_update mode in the global config: the one
// the flag names, else the person's answer the first time install runs on a
// terminal. Without either, nothing is saved and report applies.
func chooseRulesUpdate(e env, cfg config.Config, flagValue string, report *strings.Builder) error {
	mode := flagValue
	if mode == "" {
		if cfg.GlobalRulesUpdateSet || !e.tty || e.in == nil || e.prompt == nil {
			return nil
		}
		if _, err := io.WriteString(e.prompt, rulesUpdateQuestion); err != nil {
			return err
		}
		answer, err := bufio.NewReader(e.in).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		mode = config.RulesInstall
		if a := strings.ToLower(strings.TrimSpace(answer)); a == "n" || a == "no" {
			mode = config.RulesReport
		}
	}
	path, err := config.SaveRulesUpdate(e.home, mode)
	if err != nil {
		return err
	}
	fmt.Fprintf(report, "saved rules_update = %q in %s\n", mode, path)
	return nil
}

// reportCodex adds what the Codex profile leaves out and what Codex needs
// before it uses the project's settings.
func reportCodex(report *strings.Builder, plan native.Plan, root string, userConfig []byte) {
	if len(plan.SkippedForCodex) > 0 {
		fmt.Fprintf(report, "left out of the project profile, which is committed and must hold neither absolute paths nor your own rules; the hook holds them: %s\n",
			strings.Join(plan.SkippedForCodex, ", "))
	}
	roots := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
		roots = append(roots, real)
	}
	if !install.Trusted(userConfig, roots...) {
		report.WriteString("this project is not trusted in Codex: until it is, Codex ignores the project's .codex/config.toml and hooks, and only your global settings apply\n")
	}
	report.WriteString("Codex asks you to review new or changed hooks before they run: open /hooks in Codex and trust the secret-guard hooks\n")
}
