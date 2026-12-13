package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/sorokin-vladimir/secret-guard/internal/hook"
)

// hookCmd answers one hook event read from stdin. Any error exits 2, which
// both hosts treat as a refusal, so a broken hook blocks instead of passing.
func hookCmd(args []string, e env, stdin io.Reader) (string, error) {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	host := fs.String("host", "", "claude or codex")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	var h hook.Host
	switch *host {
	case "claude":
		h = hook.Claude
	case "codex":
		h = hook.Codex
	default:
		return "", errors.New("hook needs --host claude or --host codex")
	}
	input, err := io.ReadAll(stdin)
	if err != nil {
		return "", err
	}
	var ev struct {
		Name string `json:"hook_event_name"`
	}
	if json.Unmarshal(input, &ev) == nil && ev.Name == "SessionStart" {
		return sessionStart(e, *host, input)
	}
	out, err := hook.Handle(h, input, func(cwd string) (hook.Context, error) {
		ctx := e
		ctx.cwd = cwd
		set, err := loadSet(ctx)
		if err != nil {
			return hook.Context{}, err
		}
		return hook.Context{Cwd: cwd, Home: e.home, Set: set, Environ: e.environ}, nil
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}
