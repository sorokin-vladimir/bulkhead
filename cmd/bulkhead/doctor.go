package main

import (
	"os/exec"
	"slices"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/doctor"
)

// doctorCmd runs every check and reports what it found. It exits 1 when a
// check fails, so it can gate CI.
func doctorCmd(args []string, e env) (string, int, error) {
	if err := noArguments("doctor", args); err != nil {
		return "", 0, err
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	user, _, err := userLevel(e)
	if err != nil {
		return "", 0, err
	}
	root := set.Root()
	findings := doctor.Run(doctor.Env{
		Root:     root,
		Home:     e.home,
		User:     &user,
		Set:      set,
		Hosts:    adapters(e, cfg, true),
		Environ:  e.environ,
		Tracked:  gitTracked(root),
		Ignored:  cfg.Ignored,
		MaskDocs: cfg.MaskDocs,
		Formats:  cfg.IgnoreFormats,

		DenyCommands: len(cfg.DenyCommands),
		AskCommands:  len(cfg.AskCommands),
		Destructive:  cfg.Destructive == config.DestructiveAsk,
		CommandsOff:  !cfg.CommandsEnabled,
	})
	code := 0
	if slices.ContainsFunc(findings, func(f doctor.Finding) bool { return f.Status == doctor.Fail }) {
		code = 1
	}
	return renderFindings(findings, e.color), code, nil
}

// gitTracked answers whether git tracks a path, or nil when root is no git repo.
func gitTracked(root string) func(string) bool {
	if err := exec.Command("git", "-C", root, "rev-parse", "--git-dir").Run(); err != nil {
		return nil
	}
	return func(rel string) bool {
		return exec.Command("git", "-C", root, "ls-files", "--error-unmatch", "--", rel).Run() == nil
	}
}
