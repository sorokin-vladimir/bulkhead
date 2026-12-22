package main

import (
	"fmt"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/host/claude"
	"github.com/sorokin-vladimir/bulkhead/internal/host/codex"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// adapters lists every host bulkhead supports. A new host is one more line.
// probe asks for the Codex sandbox read test, which only doctor runs.
func adapters(e env, probe bool) []host.Adapter {
	var codexProbe func(root, rel string) (bool, error)
	if probe {
		codexProbe = codex.SandboxProbe()
	}
	return []host.Adapter{
		claude.New(),
		codex.New(e.codexHome, codexProbe),
	}
}

// adapterNamed returns the adapter whose name is name.
func adapterNamed(e env, name string) (host.Adapter, error) {
	var names []string
	for _, a := range adapters(e, false) {
		if a.Name() == name {
			return a, nil
		}
		names = append(names, a.Name())
	}
	return nil, fmt.Errorf("needs --host %s", strings.Join(names, " or --host "))
}

// project is what the adapters read about the project of set.
func project(e env, set *rules.Set) (host.Project, error) {
	proj, err := modules.Engine(set, e.home).Project()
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

// engine builds the enabled modules for the project around cwd.
func engine(e env, cwd string) (core.Engine, error) {
	ctx := e
	ctx.cwd = cwd
	set, err := loadSet(ctx)
	if err != nil {
		return core.Engine{}, err
	}
	return modules.Engine(set, e.home), nil
}
