package main

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
)

// hookCmd answers one hook event read from stdin. Any error exits 2, which
// both hosts treat as a refusal, so a broken hook blocks instead of passing.
func hookCmd(args []string, e env, stdin io.Reader) (string, error) {
	start := time.Now()
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("host", "", "claude or codex")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	input, err := io.ReadAll(stdin)
	if err != nil {
		return "", err
	}
	ev, err := host.Parse(input)
	if err != nil {
		return "", err
	}
	e.cwd = ev.Cwd
	set, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	a, err := adapterNamed(e, cfg, *name)
	if err != nil {
		return "", errors.New("hook " + err.Error())
	}
	if ev.HookEventName == "SessionStart" {
		return sessionStart(e, a, ev, set, cfg)
	}
	engine := modules.Engine(set, e.home, enabled(cfg))
	rec := newRecorder(e, a, ev, cfg)
	if cfg.LogVerbose {
		engine.Trace = &core.Trace{}
	}
	out, err := host.Handle(a, ev, e.environ, func(string) (core.Engine, error) {
		return engine, nil
	}, rec)
	if cfg.LogVerbose {
		rec.details(engine.Trace, time.Since(start), err)
	}
	if err != nil {
		return "", err
	}
	return string(out), nil
}
