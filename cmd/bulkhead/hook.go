package main

import (
	"errors"
	"flag"
	"io"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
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
	a, err := adapterNamed(e, *name)
	if err != nil {
		return "", errors.New("hook " + err.Error())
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
		return sessionStart(e, a, ev)
	}
	out, err := host.Handle(a, ev, e.environ, func(cwd string) (core.Engine, error) {
		return engine(e, cwd)
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}
