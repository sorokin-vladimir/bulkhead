package main

import (
	"errors"
	"flag"
	"io"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
)

// hookDeadline is when a hook gives up, for example on a file system that
// does not answer. A host waits much longer, and then lets the call through.
const hookDeadline = 60 * time.Second

var (
	errDeadline = errors.New("the hook took too long")
	// The value of a panic may quote what was being read, so it is not shown.
	errPanic = errors.New("internal error")
)

// hookCmd answers one hook event read from stdin. Any error before a call
// exits 2, which both hosts treat as a refusal, so a broken hook blocks
// instead of passing. After a call it is too late to refuse: the output is
// replaced as a whole.
func hookCmd(args []string, e env, stdin io.Reader) (string, error) {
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
	deadline := e.deadline
	if deadline == 0 {
		deadline = hookDeadline
	}
	out, err := guarded(deadline, func() (string, error) { return answer(e, *name, ev) })
	if err == nil || ev.HookEventName != "PostToolUse" || ev.ToolResponse == nil {
		return out, err
	}
	a, nameErr := adapterNamed(e, config.Config{}, *name)
	if nameErr != nil {
		return "", err
	}
	data, err := a.Withhold(ev.ToolResponse)
	return string(data), err
}

// guarded runs f and turns a panic, or no answer in time, into an error.
func guarded(deadline time.Duration, f func() (string, error)) (string, error) {
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- result{err: errPanic}
			}
		}()
		out, err := f()
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-time.After(deadline):
		return "", errDeadline
	}
}

// answer decides on the event, or masks its output.
func answer(e env, name string, ev host.Event) (string, error) {
	start := time.Now()
	if e.home == "" {
		return "", errors.New("the home directory is not known")
	}
	plain, err := adapterNamed(e, config.Config{}, name)
	if err != nil {
		return "", errors.New("hook " + err.Error())
	}
	e.sessionDir = plain.SessionDir(e.environ)
	if ev.HookEventName == "SessionStart" && e.sessionDir != "" {
		// Host files are brought up to date for the session's project only.
		e.cwd = e.sessionDir
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", err
	}
	a, err := adapterNamed(e, cfg, name)
	if err != nil {
		return "", errors.New("hook " + err.Error())
	}
	if ev.HookEventName == "SessionStart" {
		return sessionStart(e, a, ev, set, cfg)
	}
	on := enabled(cfg)
	on.Aliases = a.Aliases(e.home, e.environ).Find
	engine := modules.Engine(set, e.home, on)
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
