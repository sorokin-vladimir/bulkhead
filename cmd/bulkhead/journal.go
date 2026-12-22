package main

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/journal"
)

// journalDir is the folder of the journal.
func journalDir(e env) string {
	state := e.stateDir
	if state == "" {
		state = filepath.Join(e.home, ".local", "state")
	}
	return journal.Dir(state)
}

// recorder writes what the hook decided into the session's journal. The
// journal is a record, not the protection: a failed write never changes an
// answer, so its errors are dropped.
type recorder struct {
	j      journal.Journal
	engine core.Engine
	ev     host.Event
}

func newRecorder(e env, a host.Adapter, ev host.Event, engine core.Engine) recorder {
	return recorder{j: journal.Open(journalDir(e), a.Name(), ev.SessionID, nil), engine: engine, ev: ev}
}

func (r recorder) call() string { return journal.CallID(r.ev.ToolUseID, r.ev.ToolName, r.ev.ToolInput) }

// Decided implements host.Observer.
func (r recorder) Decided(a core.Action, d core.Decision, sent core.Verdict) {
	if d.Verdict == core.Allow {
		_ = r.j.Allowed()
		return
	}
	_ = r.j.Decision(a, d, sent, r.target(a), r.call())
}

// Ran implements host.Observer.
func (r recorder) Ran(core.Action) { _ = r.j.Ran(r.call()) }

// target is what the call acts on, with secret values masked by the same
// filters as tool output.
func (r recorder) target(a core.Action) string {
	t := a.Command
	if t == "" {
		t = strings.Join(a.Paths, " ")
	}
	if out, changed, err := r.engine.Filter(a, t); err == nil && changed {
		if s, ok := out.(string); ok {
			return s
		}
	}
	return t
}

// logCmd shows the journal of the latest session, of a session named by an
// id prefix, or the list of sessions.
func logCmd(args []string, e env) (string, error) {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	list := fs.Bool("list", false, "list the sessions in the journal")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	sessions, err := journal.Sessions(journalDir(e))
	if err != nil {
		return "", err
	}
	if len(sessions) == 0 {
		return "the journal is empty\n", nil
	}
	if *list {
		var b strings.Builder
		for _, s := range sessions {
			fmt.Fprintf(&b, "%s  %-6s  %s  %d allowed\n", s.Changed.Local().Format("2006-01-02 15:04"), s.Host, s.ID, s.Allowed)
		}
		return b.String(), nil
	}
	s := sessions[0]
	if fs.NArg() > 0 {
		found := false
		for _, x := range sessions {
			if strings.HasPrefix(x.ID, fs.Arg(0)) {
				s, found = x, true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("no session %q in the journal; bulkhead log --list shows them", fs.Arg(0))
		}
	}
	records, err := journal.Read(s.Path)
	if err != nil {
		return "", err
	}
	return renderSession(s, records), nil
}

func renderSession(s journal.Session, records []journal.Record) string {
	ran := map[string]bool{}
	asks, denies := 0, 0
	for _, r := range records {
		switch r.Event {
		case "ask-outcome":
			ran[r.Call] = true
		case "ask":
			asks++
		case "deny":
			denies++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "session %s (%s), last change %s: %d allowed, %d asked, %d denied\n",
		s.ID, s.Host, s.Changed.Local().Format("2006-01-02 15:04"), s.Allowed, asks, denies)
	for _, r := range records {
		at := r.Time.Local().Format(time.TimeOnly)
		switch r.Event {
		case "ask", "deny":
			what := r.Event
			if r.Sent != "" {
				what += ", sent as " + r.Sent
			}
			if r.Event == "ask" {
				if ran[r.Call] {
					what += ", you allowed it"
				} else if r.Sent == "" {
					what += ", did not run"
				}
			}
			fmt.Fprintf(&b, "%s  %s  %s/%s  %s: %s\n", at, what, r.Module, r.Rule, r.Tool, r.Target)
			if r.Reason != "" {
				fmt.Fprintf(&b, "          %s\n", r.Reason)
			}
		case "ignored":
			fmt.Fprintf(&b, "%s  ignored in .bulkhead.toml: %s\n", at, strings.Join(r.Keys, ", "))
		}
	}
	return b.String()
}
