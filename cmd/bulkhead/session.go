package main

import (
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/journal"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// sessionStart brings the person's own host settings and those of a set-up
// project up to date with the current rules when a session starts, or tells
// the person what to run, as rules_update says; a project's rules_update
// counts for the project only. On every source it lets the adapter set up the
// session and names project config entries that had no effect.
// Its only output is one line for the person: nothing goes to the model, so
// the agent does not act on it.
func sessionStart(e env, a host.Adapter, ev host.Event, set *rules.Set, cfg config.Config) (string, error) {
	lines, err := sessionLines(e, a, ev, set, cfg)
	if err != nil {
		return "", err
	}
	out, err := a.Message(lines)
	return string(out), err
}

// sessionLines does the work of sessionStart and returns what to tell.
func sessionLines(e env, a host.Adapter, ev host.Event, set *rules.Set, cfg config.Config) (lines []string, err error) {
	if err := a.Begin(e.environ, cfg.MaskFailed && cfg.SecretsEnabled); err != nil {
		lines = append(lines, "bulkhead: the output of failed commands is not masked in this session: "+err.Error())
	}
	// The journal is a record, not the protection: its errors are dropped.
	dir := journalDir(e)
	if l := ignoredLine(cfg); l != "" {
		lines = append(lines, l)
		_ = journal.Open(dir, a.Name(), ev.SessionID, nil).Ignored(cfg.IgnoredKeys())
	}
	// The other sources continue a session whose rules were checked.
	if ev.Source != "startup" && ev.Source != "resume" {
		return lines, nil
	}
	lines = append(lines, renamed)
	_ = journal.Clean(dir, time.Duration(cfg.LogMaxAgeDays)*24*time.Hour, int64(cfg.LogMaxSizeMB)<<20, time.Now())
	u, own, err := userLevel(e)
	if err != nil {
		return nil, err
	}
	if l := a.SyncUser(u, own.RulesUpdate == config.RulesInstall); l != "" {
		lines = append(lines, l)
	}
	if atHome(e, set.Root()) {
		return lines, nil
	}
	p, err := project(e, set, cfg)
	if err != nil {
		return nil, err
	}
	if l := a.Sync(p, cfg.RulesUpdate == config.RulesInstall); l != "" {
		lines = append(lines, l)
	}
	return lines, nil
}
