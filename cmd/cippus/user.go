package main

import (
	"errors"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/config"
	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/modules"
)

// userLevel is what the adapters read about the person's own host settings.
// Only the user config counts: a project must not reach beyond itself.
func userLevel(e env) (host.User, config.Config, error) {
	cfg, err := config.Load(e.home)
	if err != nil {
		return host.User{}, config.Config{}, err
	}
	return userFor(e, cfg), cfg, nil
}

// userFor is the user level under cfg.
func userFor(e env, cfg config.Config) host.User {
	set := setFor(e, []string{e.home}, cfg)
	return host.User{
		Home:       e.home,
		Projection: modules.Engine(set, e.home, enabled(cfg)).ProjectUser(),
		Environ:    e.environ,
	}
}

// atHome tells whether root is the person's home directory. What would be a
// project's host files there are the person's own settings.
func atHome(e env, root string) bool { return host.SameFolder(root, e.home) }

// installUser writes hooks and rules into the person's own host settings, for
// every project at once.
func installUser(e env, name, rulesUpdate string, strict, dryRun bool) (string, int, error) {
	if strict {
		return "", 0, errors.New("--strict does not go with --user: it would turn the sandbox on in every project; run install --strict in the projects that need it")
	}
	pick := func(cfg config.Config) (hosts, skipped []host.Adapter, err error) {
		return hostsFor(e, cfg, name, func(a host.Adapter) bool { return a.SetUpForUser(e.home) || a.FromBulkheadForUser(e.home) })
	}
	// Settings move only once, so a call that cannot end well must not start.
	_, cfg, err := userLevel(e)
	if err != nil {
		return "", 0, err
	}
	if _, _, err := pick(cfg); err != nil {
		return "", 0, err
	}
	var report strings.Builder
	if !dryRun {
		if err := migrated(&report, func() ([]string, error) { return config.MigrateUser(e.home) }); err != nil {
			return "", 0, err
		}
	}
	u, cfg, err := userLevel(e)
	if err != nil {
		return "", 0, err
	}
	hosts, skipped, err := pick(cfg)
	if err != nil {
		return "", 0, err
	}
	if !dryRun {
		if err := chooseRulesUpdate(e, cfg, rulesUpdate, &report); err != nil {
			return "", 0, err
		}
	}
	code := installAll(hosts, skipped, "cippus install --user", dryRun, &report,
		func(a host.Adapter) (string, error) { return a.InstallUser(u, dryRun) }, nil)
	return report.String(), code, nil
}
