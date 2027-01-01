package main

import (
	"fmt"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/host/antigravity"
	"github.com/sorokin-vladimir/bulkhead/internal/host/claude"
	"github.com/sorokin-vladimir/bulkhead/internal/host/codex"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// adapters lists every host bulkhead supports. A new host is one more line.
// probe asks for the Codex sandbox read test, which only doctor runs.
func adapters(e env, cfg config.Config, probe bool) []host.Adapter {
	var codexProbe func(root, rel string) (bool, error)
	if probe {
		codexProbe = codex.SandboxProbe()
	}
	codexAsk := core.Deny
	if cfg.CodexAsk == config.AskAllow {
		codexAsk = core.Allow
	}
	return []host.Adapter{
		claude.New(),
		codex.New(e.codexHome, codexProbe).WithAskFallback(codexAsk),
		antigravity.New(),
	}
}

// adapterNamed returns the adapter whose name is name.
func adapterNamed(e env, cfg config.Config, name string) (host.Adapter, error) {
	var names []string
	for _, a := range adapters(e, cfg, false) {
		if a.Name() == name {
			return a, nil
		}
		names = append(names, a.Name())
	}
	return nil, fmt.Errorf("needs --host %s", strings.Join(names, " or --host "))
}

// enabled is which modules cfg turns on.
func enabled(cfg config.Config) modules.Enabled {
	on := modules.Enabled{Secrets: cfg.SecretsEnabled, MaskDocs: cfg.MaskDocs, IgnoreFormats: cfg.IgnoreFormats, MaskNames: cfg.MaskNames}
	if cfg.CommandsEnabled {
		on.DenyCommands, on.AskCommands, on.AllowCommands = cfg.DenyCommands, cfg.AskCommands, cfg.AllowCommands
		on.Destructive = cfg.Destructive == config.DestructiveAsk
	}
	return on
}

// project is what the adapters read about the project of set.
func project(e env, set *rules.Set, cfg config.Config) (host.Project, error) {
	proj, err := modules.Engine(set, e.home, enabled(cfg)).Project()
	if err != nil {
		return host.Project{}, err
	}
	return host.Project{
		Root:       set.Root(),
		Projection: proj,
		Protected:  func(abs string) bool { _, ok := set.Match(abs); return ok },
		Tracked:    gitTracked(set.Root()),
	}, nil
}

// ignoredLine is one line for the person about project config entries that
// had no effect, or nothing.
func ignoredLine(cfg config.Config) string {
	keys := cfg.IgnoredKeys()
	if len(keys) == 0 {
		return ""
	}
	return "bulkhead ignored " + strings.Join(keys, ", ") + " in .bulkhead.toml: only your user config may weaken it"
}
