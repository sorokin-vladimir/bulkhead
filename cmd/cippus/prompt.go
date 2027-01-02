package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sorokin-vladimir/cippus/internal/config"
	"github.com/sorokin-vladimir/cippus/internal/core"
	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/modules"
	"github.com/sorokin-vladimir/cippus/internal/modules/secrets"
	"github.com/sorokin-vladimir/cippus/internal/rules"
)

// maxFound is how many secrets of one message a refusal names.
const maxFound = 3

// promptAnswer holds a message back when it has a secret in it: no host lets
// a hook change one.
func promptAnswer(e env, a host.Adapter, ev host.Event, set *rules.Set, cfg config.Config) (string, error) {
	if cfg.Prompts == config.PromptsOff {
		return "", nil
	}
	start := time.Now()
	action := core.Action{Cwd: ev.Cwd, Env: e.environ, SessionID: ev.SessionID}
	if cfg.LogVerbose {
		action.Trace = &core.Trace{}
	}
	found, err := modules.Secrets(set, e.home, enabled(cfg)).Prompt(action, ev.Prompt)
	rec := newRecorder(e, a, ev, cfg)
	if cfg.LogVerbose {
		rec.details(action.Trace, time.Since(start), err)
	}
	if err != nil || len(found) == 0 {
		return "", err
	}
	rec.heldBack(action, found)
	out, err := a.HoldBack(heldBack(found, ev.Automatic(), shown(e, config.UserPath(e.home))))
	return string(out), err
}

// heldBack tells the person why a message did not go out. automatic is for one
// that nobody typed, userConfig the file with the settings that count.
func heldBack(found []secrets.Found, automatic bool, userConfig string) string {
	var list, formats []string
	for _, f := range found[:min(len(found), maxFound)] {
		list = append(list, fmt.Sprintf("line %d holds a secret, %s", f.Line, f.What))
		if f.Format != "" {
			formats = append(formats, strconv.Quote(f.Format))
		}
	}
	if more := len(found) - maxFound; more > 0 {
		list = append(list, fmt.Sprintf("and %d more", more))
	}
	what := strings.Join(list, "; ") + ".\n"
	if automatic {
		return "cippus: a message to the agent was held back: " + what +
			"The agent was not told. If it waits for a Monitor, ask it to read the output file: the value is masked there."
	}
	text := "cippus: this message was not sent: " + what +
		"Take the value out and send it again: the agent can use it by its name. " +
		"The message is still in your input, or in the prompt history (↑).\n"
	if len(formats) > 0 {
		text += "If it is no secret: ignore_formats = [" + strings.Join(formats, ", ") + "] under [secrets] in " + userConfig + "\n"
	}
	return text + `To turn this check off: prompts = "off" under [secrets] in ` + userConfig
}
