package main

import (
	"encoding/json"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
)

// sessionStart brings the host settings of a set-up project up to date with
// the current rules when a session starts, or tells the person what to run,
// as rules_update says. Its only output is one line for the person: nothing
// goes to the model, so the agent does not act on it.
func sessionStart(e env, a host.Adapter, ev host.Event) (string, error) {
	if ev.Source != "startup" && ev.Source != "resume" {
		return "", nil
	}
	e.cwd = ev.Cwd
	set, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	p, err := project(e, set)
	if err != nil {
		return "", err
	}
	msg := a.Sync(p, cfg.RulesUpdate == config.RulesInstall)
	if msg == "" {
		return "", nil
	}
	out, err := json.Marshal(map[string]string{"systemMessage": msg})
	return string(out), err
}
