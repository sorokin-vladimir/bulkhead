package main

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/journal"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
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
	j journal.Journal
	// masker hides secrets in what is recorded. It works whatever modules the
	// config turns off: the journal stays on disk.
	masker *secrets.Module
	ev     host.Event
}

func newRecorder(e env, a host.Adapter, ev host.Event, cfg config.Config) recorder {
	return recorder{
		j:      journal.Open(journalDir(e), a.Name(), ev.SessionID, nil),
		masker: secrets.New(ruleSet(e, cfg), e.home),
		ev:     ev,
	}
}

func (r recorder) call() string { return journal.CallID(r.ev.ToolUseID, r.ev.ToolName, r.ev.ToolInput) }

// Decided implements host.Observer.
func (r recorder) Decided(a core.Action, d core.Decision, sent core.Verdict) {
	if d.Verdict == core.Allow {
		_ = r.j.Allowed()
		return
	}
	target := a.Command
	if target == "" {
		target = strings.Join(a.Paths, " ")
	}
	target, d.Reason, d.Private = r.masked(a, target), r.reason(a, d), false
	_ = r.j.Decision(a, d, sent, target, r.call())
}

// heldBack records a message that did not go out. Its text is the person's own
// and no action of the agent, so it is left out, masked or not.
func (r recorder) heldBack(a core.Action, found []secrets.Found) {
	var lines []string
	for _, f := range found {
		lines = append(lines, fmt.Sprintf("line %d: %s", f.Line, f.Source))
	}
	a.Tool = "message"
	d := core.Decision{Verdict: core.Deny, Module: secrets.Name, Rule: "prompt", Reason: r.masked(a, strings.Join(lines, "; "))}
	_ = r.j.Decision(a, d, core.Deny, "(text not recorded)", "")
}

// Ran implements host.Observer.
func (r recorder) Ran(core.Action) { _ = r.j.Ran(r.call()) }

// leftOut stands in the journal for a text that could not be masked.
const leftOut = "(left out: masking failed)"

// masked is text as the journal may keep it. A text that cannot be masked is
// left out.
func (r recorder) masked(a core.Action, text string) string {
	out, err := r.masker.ForJournal(a, text)
	if err != nil {
		return leftOut
	}
	return out
}

func (r recorder) reason(a core.Action, d core.Decision) string {
	if d.Private {
		return "(answered from the file's content, not recorded)"
	}
	return r.masked(a, d.Reason)
}

// details adds the verbose record of the call.
func (r recorder) details(trace *core.Trace, took time.Duration, failed error) {
	d := journal.Details{Hook: r.ev.HookEventName, TookMS: float64(took.Microseconds()) / 1000}
	if failed != nil {
		// What was traced before the failure did not pass through masking.
		d.Problem = "masking-failed"
	} else {
		d.Replaced, d.Files = trace.Replaced, trace.Sources
	}
	_ = r.j.Verbose(r.ev.ToolName, r.call(), d)
}

// logCmd shows the journal of the latest session, of a session named by an
// id prefix, or the list of sessions.
func logCmd(args []string, e env) (string, error) {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	list := fs.Bool("list", false, "list the sessions in the journal")
	verbose := fs.Bool("verbose", false, "also show how each hook call went")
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
	var records []journal.Record
	if s.Path != "" {
		if records, err = journal.Read(s.Path); err != nil {
			return "", err
		}
	}
	return renderSession(s, records, *verbose), nil
}

// renderDetails shows one verbose record under its time.
func renderDetails(b *strings.Builder, at string, r journal.Record) {
	const indent = "          "
	d := r.Details
	fmt.Fprintf(b, "%s  %s  %s  %.1f ms\n", at, d.Hook, r.Tool, d.TookMS)
	if d.Problem != "" {
		fmt.Fprintf(b, "%s%s\n", indent, d.Problem)
	}
	guess := func(yes bool) string {
		if yes {
			return ", by guess"
		}
		return ""
	}
	for _, x := range d.Replaced {
		fmt.Fprintf(b, "%smasked  %d x %s from %s%s\n", indent, x.Count, x.Kind, x.Source, guess(x.Guess))
	}
	for _, f := range d.Files {
		if f.Skipped != "" {
			fmt.Fprintf(b, "%sfile    %s: skipped, %s\n", indent, f.File, f.Skipped)
			continue
		}
		fmt.Fprintf(b, "%sfile    %s: %s, %s%s\n", indent, f.File, f.Format, host.Count(f.Values, "value"), guess(f.Guess))
	}
}

func renderSession(s journal.Session, records []journal.Record, verbose bool) string {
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
		case "details":
			if verbose && r.Details != nil {
				renderDetails(&b, at, r)
			}
		case "ignored":
			fmt.Fprintf(&b, "%s  ignored in .bulkhead.toml: %s\n", at, strings.Join(r.Keys, ", "))
		}
	}
	return b.String()
}
