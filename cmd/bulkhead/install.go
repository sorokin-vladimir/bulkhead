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

// installCmd writes the hosts' own rules and hooks for the current project.
// It exits 2 when a host could not be set up; the others are set up anyway.
func installCmd(args []string, e env) (string, int, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := ""
	fs.Func("host", "claude or codex; every host in use when left out", func(s string) error {
		if name != "" {
			return errors.New("only one host can be named; run install without --host to set up every host you use")
		}
		name = s
		return nil
	})
	strict := fs.Bool("strict", false, "also turn the sandbox on, which changes how the agent works")
	dryRun := fs.Bool("dry-run", false, "show what would be written, write nothing")
	rulesUpdate := fs.String("rules-update", "", "install or report: what a session start does when rules are missing")
	if err := fs.Parse(args); err != nil {
		return "", 0, err
	}
	if err := noArguments("install", fs.Args()); err != nil {
		return "", 0, err
	}
	if *rulesUpdate != "" && *rulesUpdate != config.RulesInstall && *rulesUpdate != config.RulesReport {
		return "", 0, fmt.Errorf("--rules-update is %q, want %s or %s", *rulesUpdate, config.RulesInstall, config.RulesReport)
	}
	o := host.Options{Level: install.Default, DryRun: *dryRun}
	if *strict {
		o.Level = install.Strict
	}

	// Settings move only once, so a call that cannot end well must not start.
	_, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	if _, _, err := hostsFor(e, cfg, name); err != nil {
		return "", 0, err
	}

	var report strings.Builder
	if !*dryRun {
		for _, migrate := range []func() ([]string, error){
			func() ([]string, error) { return config.MigrateUser(e.home) },
			func() ([]string, error) { return config.MigrateProject(e.home, projectRoot(e.cwd)) },
		} {
			lines, err := migrate()
			if err != nil {
				return "", 0, err
			}
			for _, l := range lines {
				report.WriteString(l + "\n")
			}
		}
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	hosts, skipped, err := hostsFor(e, cfg, name)
	if err != nil {
		return "", 0, err
	}
	p, err := project(e, set, cfg)
	if err != nil {
		return "", 0, err
	}
	if l := ignoredLine(cfg); l != "" {
		report.WriteString(l + "\n")
	}
	if !*dryRun {
		if err := chooseRulesUpdate(e, cfg, *rulesUpdate, &report); err != nil {
			return "", 0, err
		}
	}
	var done, failed []string
	for _, a := range hosts {
		out, err := a.Install(p, o)
		if err != nil {
			failed = append(failed, fmt.Sprintf("not installed for %s: %v\n", a.Title(), err))
			continue
		}
		report.WriteString(out)
		done = append(done, a.Title())
	}
	for _, x := range p.Projection.Expanded {
		fmt.Fprintf(&report, "%q covers an allowed file, so it went in as the files it protects now (%s); run install again when such files are added\n",
			x.Pattern, strings.Join(x.Files, ", "))
	}
	verb := "installed"
	if *dryRun {
		verb = "would install"
	}
	if len(done) > 0 {
		fmt.Fprintf(&report, "%s for %s\n", verb, strings.Join(done, " and "))
	}
	for _, a := range skipped {
		fmt.Fprintf(&report, "skipped %s: not found on this computer; to set it up anyway: bulkhead install --host %s\n", a.Title(), a.Name())
	}
	report.WriteString(strings.Join(failed, ""))
	if len(failed) > 0 {
		return report.String(), 2, nil
	}
	return report.String(), 0, nil
}

// noArguments refuses words a command would drop without telling.
func noArguments(command string, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("%s takes no arguments, got %q; see bulkhead help %s", command, args[0], command)
}

// hostsFor is which hosts install sets up: the named one, or without a name
// those the person uses and those the project already has hooks for. The
// others are skipped, as their files would get committed for nothing.
func hostsFor(e env, cfg config.Config, name string) (hosts, skipped []host.Adapter, err error) {
	if name != "" {
		a, err := adapterNamed(e, cfg, name)
		if err != nil {
			return nil, nil, errors.New("install " + err.Error())
		}
		return []host.Adapter{a}, nil, nil
	}
	p := host.Project{Root: projectRoot(e.cwd)}
	for _, a := range adapters(e, cfg, false) {
		if a.InUse(e.home) || a.Hooks(p) >= host.HooksOutdated {
			hosts = append(hosts, a)
		} else {
			skipped = append(skipped, a)
		}
	}
	if len(hosts) == 0 {
		_, err := adapterNamed(e, cfg, name)
		return nil, nil, fmt.Errorf("no host found on this computer: install %w", err)
	}
	return hosts, skipped, nil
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
