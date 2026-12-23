package main

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/journal"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// sessionStart brings the host settings of a set-up project up to date with
// the current rules when a session starts, or tells the person what to run,
// as rules_update says, and names project config entries that had no effect.
// On every source it lets the adapter set up the session.
// Its only output is one line for the person: nothing goes to the model, so
// the agent does not act on it.
func sessionStart(e env, a host.Adapter, ev host.Event, set *rules.Set, cfg config.Config) (string, error) {
	var lines []string
	if err := a.Begin(e.environ, cfg.MaskFailed && cfg.SecretsEnabled); err != nil {
		lines = append(lines, "bulkhead: the output of failed commands is not masked in this session: "+err.Error())
	}
	// The other sources continue a session whose rules were checked.
	if ev.Source != "startup" && ev.Source != "resume" {
		return personMessage(lines)
	}
	// The journal is a record, not the protection: its errors are dropped.
	dir := journalDir(e)
	_ = journal.Clean(dir, time.Duration(cfg.LogMaxAgeDays)*24*time.Hour, int64(cfg.LogMaxSizeMB)<<20, time.Now())
	_ = journal.Open(dir, a.Name(), ev.SessionID, nil).Ignored(cfg.IgnoredKeys())
	p, err := project(e, set, cfg)
	if err != nil {
		return "", err
	}
	for _, l := range []string{ignoredLine(cfg), a.Sync(p, cfg.RulesUpdate == config.RulesInstall)} {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return personMessage(lines)
}

// personMessage is hook output with lines only the person sees.
func personMessage(lines []string) (string, error) {
	if len(lines) == 0 {
		return "", nil
	}
	out, err := json.Marshal(map[string]string{"systemMessage": strings.Join(lines, " | ")})
	return string(out), err
}
