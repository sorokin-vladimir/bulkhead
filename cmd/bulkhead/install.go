package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
)

// installCmd writes the host's own rules and hooks for the current project.
func installCmd(args []string, e env) (string, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("host", "", "claude or codex")
	strict := fs.Bool("strict", false, "also turn the sandbox on, which changes how the agent works")
	dryRun := fs.Bool("dry-run", false, "show what would be written, write nothing")
	rulesUpdate := fs.String("rules-update", "", "install or report: what a session start does when rules are missing")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if *rulesUpdate != "" && *rulesUpdate != config.RulesInstall && *rulesUpdate != config.RulesReport {
		return "", fmt.Errorf("--rules-update is %q, want %s or %s", *rulesUpdate, config.RulesInstall, config.RulesReport)
	}
	o := host.Options{Level: install.Default, DryRun: *dryRun}
	if *strict {
		o.Level = install.Strict
	}

	// Settings move only once, so a call that cannot end well must not start.
	_, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	if _, err := adapterNamed(e, cfg, *name); err != nil {
		return "", errors.New("install " + err.Error())
	}

	var report strings.Builder
	if !*dryRun {
		for _, migrate := range []func() ([]string, error){
			func() ([]string, error) { return config.MigrateUser(e.home) },
			func() ([]string, error) { return config.MigrateProject(e.home, projectRoot(e.cwd)) },
		} {
			lines, err := migrate()
			if err != nil {
				return "", err
			}
			for _, l := range lines {
				report.WriteString(l + "\n")
			}
		}
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	a, err := adapterNamed(e, cfg, *name)
	if err != nil {
		return "", errors.New("install " + err.Error())
	}
	p, err := project(e, set, cfg)
	if err != nil {
		return "", err
	}
	if l := ignoredLine(cfg); l != "" {
		report.WriteString(l + "\n")
	}
	if !*dryRun {
		if err := chooseRulesUpdate(e, cfg, *rulesUpdate, &report); err != nil {
			return "", err
		}
	}
	out, err := a.Install(p, o)
	if err != nil {
		return "", err
	}
	report.WriteString(out)
	for _, x := range p.Projection.Expanded {
		fmt.Fprintf(&report, "%q covers an allowed file, so it went in as the files it protects now (%s); run install again when such files are added\n",
			x.Pattern, strings.Join(x.Files, ", "))
	}
	return report.String(), nil
}

const rulesUpdateQuestion = `When a bulkhead upgrade or a config change adds rules, should
bulkhead write them into the project settings at session start?
  [Y] yes, write them and tell me (install)
  [n] no, only tell me what to run (report)
> `

// chooseRulesUpdate saves the rules_update mode in the user config: the one
// the flag names, else the person's answer the first time install runs on a
// terminal. Without either, nothing is saved and report applies.
func chooseRulesUpdate(e env, cfg config.Config, flagValue string, report *strings.Builder) error {
	mode := flagValue
	if mode == "" {
		if cfg.UserRulesUpdateSet || !e.tty || e.in == nil || e.prompt == nil {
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
