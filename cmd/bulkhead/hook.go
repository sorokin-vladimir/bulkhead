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

// promptDeadline is the same for a message: the person waits for it, and
// Claude Code gives up after 30 s without a word about what was not checked.
const promptDeadline = 10 * time.Second

var (
	errDeadline = errors.New("the hook took too long")
	// The value of a panic may quote what was being read, so it is not shown.
	errPanic = errors.New("internal error")
)

// hookCmd answers one hook event read from stdin. Any error before a call is
// a refusal, so a broken hook blocks instead of passing: exit code 2, or an
// answer that says so where the host does not go by the code. After a call it
// is too late to refuse: the output is replaced as a whole.
func hookCmd(args []string, e env, stdin io.Reader) (string, error) {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("host", "", "the host that calls the hook")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	a, err := adapterNamed(e, config.Config{}, *name)
	if err != nil {
		return "", errors.New("hook " + err.Error())
	}
	var ev host.Event
	refuse := func(err error) (string, error) {
		if out := a.Refuse(ev.HookEventName, err); out != nil {
			return string(out), nil
		}
		return "", err
	}
	input, err := io.ReadAll(stdin)
	if err != nil {
		return refuse(err)
	}
	if ev, err = a.Parse(input); err != nil {
		return refuse(err)
	}
	e.cwd = ev.Cwd
	deadline := e.deadline
	if deadline == 0 {
		deadline = hookDeadline
	}
	if ev.HookEventName == host.PromptEvent {
		deadline = min(deadline, promptDeadline)
	}
	work := e.answer
	if work == nil {
		work = answer
	}
	out, err := guarded(deadline, func() (string, error) { return work(e, *name, ev) })
	switch {
	case err == nil && out == "":
		return string(a.Nothing()), nil
	case err == nil:
		return out, nil
	case ev.HookEventName == host.PromptEvent:
		// The one failure that refuses nothing: with a broken bulkhead the
		// person could not even ask the agent for help.
		data, err := a.Message([]string{"bulkhead: this message was not checked for secrets: " + err.Error() + ". Run bulkhead doctor"})
		return string(data), err
	case ev.HookEventName != "PostToolUse" || ev.ToolResponse == nil:
		return refuse(err)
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
	if ev.HookEventName == host.PromptEvent {
		return promptAnswer(e, a, ev, set, cfg)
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
