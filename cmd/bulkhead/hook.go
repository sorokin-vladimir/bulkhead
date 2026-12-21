package main

import (
	"errors"
	"flag"
	"io"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
)

// hookCmd answers one hook event read from stdin. Any error exits 2, which
// both hosts treat as a refusal, so a broken hook blocks instead of passing.
func hookCmd(args []string, e env, stdin io.Reader) (string, error) {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("host", "", "claude or codex")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	h, ok := host.ByName(*name)
	if !ok {
		return "", errors.New("hook needs --host claude or --host codex")
	}
	input, err := io.ReadAll(stdin)
	if err != nil {
		return "", err
	}
	ev, err := host.Parse(input)
	if err != nil {
		return "", err
	}
	if ev.HookEventName == "SessionStart" {
		return sessionStart(e, h.Name(), input)
	}
	out, err := host.Handle(h, ev, e.environ, func(cwd string) (core.Engine, error) {
		return engine(e, cwd)
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// engine builds the enabled modules for the project around cwd.
func engine(e env, cwd string) (core.Engine, error) {
	ctx := e
	ctx.cwd = cwd
	set, err := loadSet(ctx)
	if err != nil {
		return core.Engine{}, err
	}
	return core.Engine{Modules: []core.Module{secrets.New(set, e.home)}}, nil
}
