// Package core asks every enabled module about one action of the agent and
// keeps the strictest answer. It knows neither hosts nor layers: host
// adapters turn hook events into actions and decisions back into the host's
// protocol, and modules judge actions without knowing which host sent them.
package core

import "regexp"

// Verdict is what may happen to an action. The order matters: a higher
// verdict is stricter.
type Verdict int

// Verdicts, from the most permissive to the strictest.
const (
	Allow Verdict = iota
	Ask
	Deny
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Ask:
		return "ask"
	case Deny:
		return "deny"
	}
	return "unknown"
}

// Decision is one module's answer on one action. The zero value allows.
type Decision struct {
	Verdict Verdict
	Module  string
	Rule    string
	Reason  string
	// Private marks a Reason that quotes a file's content, such as a list of
	// key names: it goes to the agent and stays out of the journal.
	Private bool
}

// Strictest returns the decision with the highest verdict. Among equally
// strict decisions the first one wins, so its reason is the one shown.
func Strictest(ds ...Decision) Decision {
	var out Decision
	for _, d := range ds {
		if d.Verdict > out.Verdict {
			out = d
		}
	}
	return out
}

// Kind is what an action does, as far as modules need to know.
type Kind int

// Action kinds.
const (
	// Other is a tool call no module has a model for, such as an MCP tool.
	Other Kind = iota
	// Command runs a shell command line.
	Command
	// Read reads or searches files at Paths.
	Read
	// Write creates, changes or deletes files at Paths.
	Write
)

// Action is one tool call of the agent, without host specifics.
type Action struct {
	Kind Kind
	// Tool is the host's own tool name, for modules that care about a
	// specific tool and for the log.
	Tool    string
	Command string
	Paths   []string
	// Written is the new text a Write puts into Paths, as far as the host
	// tells it.
	Written []string
	// Cwd is the directory the agent works in.
	Cwd string
	// Env is the environment the hook inherited from the host, as KEY=VALUE.
	// It is not the environment of the command: an earlier export or an
	// assignment inside the command line is not in it.
	Env       []string
	SessionID string
	Session   SessionState
	// Cut matches the mark the host leaves where it cut text out of a long
	// output before the filters see it; nil when it hands over all of it.
	Cut *regexp.Regexp
	// Trace, when not nil, takes what a filter did.
	Trace *Trace
}

// Module is one independently enabled part of the protection.
type Module interface {
	Name() string
	Decide(Action) Decision
}

// OutputFilter is a module that rewrites what a tool returned, such as
// masking secret values. changed is false when out is returned as is.
type OutputFilter interface {
	Filter(a Action, out any) (filtered any, changed bool, err error)
}

// Engine runs the enabled modules.
type Engine struct {
	Modules []Module
	// Trace, when not nil, is handed to the filters with every action.
	Trace *Trace
}

// Decide asks every module and returns the strictest decision.
func (e Engine) Decide(a Action) Decision {
	return Strictest(e.DecideEach(a)...)
}

// DecideEach returns every module's decision, in module order. A module
// that leaves Module empty gets its name filled in.
func (e Engine) DecideEach(a Action) []Decision {
	ds := make([]Decision, 0, len(e.Modules))
	for _, m := range e.Modules {
		d := m.Decide(a)
		if d.Module == "" {
			d.Module = m.Name()
		}
		ds = append(ds, d)
	}
	return ds
}

// Filter passes a tool's output through every module that filters output,
// in module order.
func (e Engine) Filter(a Action, out any) (any, bool, error) {
	if e.Trace != nil {
		a.Trace = e.Trace
	}
	changed := false
	for _, m := range e.Modules {
		f, ok := m.(OutputFilter)
		if !ok {
			continue
		}
		next, c, err := f.Filter(a, out)
		if err != nil {
			return nil, false, err
		}
		if c {
			out, changed = next, true
		}
	}
	return out, changed, nil
}
