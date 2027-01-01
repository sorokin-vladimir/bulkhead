// Package commands holds the agent to the person's own rules about commands:
// what it must not run, and what it may run only when the person agrees.
package commands

import (
	"fmt"
	"path/filepath"
	"slices"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// Name is the module's name in decisions, config and the log.
const Name = "commands"

// ruleNesting names the denial of a line that no rule explains.
const ruleNesting = "nesting"

// Module judges commands by rules from the config. It has none of its own.
type Module struct {
	home  string
	deny  []config.CommandRule
	ask   []config.CommandRule
	allow []shell.Pattern

	// destructive turns the built-in list on.
	destructive bool
	// temps are the folders for temporary files, next to $TMPDIR.
	temps []string

	// shellAlias finds an alias of the agent's shell; nil when it has none.
	shellAlias func(name string) (string, bool)
	// gitAlias finds an alias of git in the first folder of dirs that exists.
	gitAlias func(dirs, env []string, name string) (string, bool)
}

// New returns the module for the rules of the config. An allow opens the
// command it names to every rule.
func New(home string, deny, ask []config.CommandRule, allow []shell.Pattern) *Module {
	return &Module{home: home, deny: deny, ask: ask, allow: allow, gitAlias: askGit}
}

// Name implements core.Module.
func (m *Module) Name() string { return Name }

// Decide implements core.Module.
func (m *Module) Decide(a core.Action) core.Decision {
	if a.Kind != core.Command || len(m.deny)+len(m.ask) == 0 && !m.destructive {
		return core.Decision{}
	}
	var d core.Decision
	l := shell.Line{Cwd: a.Cwd, Home: m.home, Environ: a.Env}
	if len(m.temps) > 0 {
		// Nothing is there yet, which is what matters about it.
		l.Temp = filepath.ToSlash(m.temps[0]) + "/bulkhead-mktemp"
	}
	shell.Walk(a.Command, l, judge{m: m, out: &d, around: &surroundings{}})
	return d
}

func (m *Module) allows(c shell.Call) bool {
	return slices.ContainsFunc(m.allow, func(p shell.Pattern) bool { return p.Match(c) == shell.Fits })
}

// command judges one command, apart from those inside it.
func (m *Module) command(c shell.Call) core.Decision {
	if m.allows(c) {
		return core.Decision{}
	}
	var ds []core.Decision
	for _, list := range []struct {
		verdict core.Verdict
		rules   []config.CommandRule
	}{{core.Deny, m.deny}, {core.Ask, m.ask}} {
		// A rule that fits explains more than one that may.
		for _, match := range []shell.Match{shell.Fits, shell.Unclear} {
			for _, r := range list.rules {
				if r.Pattern.Match(c) == match {
					ds = append(ds, core.Decision{
						Verdict: list.verdict, Module: Name, Rule: r.Pattern.String(), Reason: reason(list.verdict, match, r),
					})
				}
			}
		}
	}
	return core.Strictest(ds...)
}

// reason is what the host shows: a denial goes to the agent, an ask to the
// person.
func reason(v core.Verdict, match shell.Match, r config.CommandRule) string {
	user := r.Source == config.UserSource
	if v == core.Ask {
		whose := "a rule of this project asks first"
		if user {
			whose = "your own rule asks first"
		}
		if match == shell.Unclear {
			return fmt.Sprintf("bulkhead: this may be `%s`, which needs your approval: %s", r.Pattern, whose)
		}
		return fmt.Sprintf("bulkhead: `%s` needs your approval: %s", r.Pattern, whose)
	}
	whose := "a rule of this project"
	if user {
		whose = "the user's own rule"
	}
	if match == shell.Unclear {
		return fmt.Sprintf("bulkhead: `%s` is banned by %s, and the text does not tell which %s command this is. Write it out in full, without a variable or a substitution.",
			r.Pattern, whose, r.Pattern.Name())
	}
	return fmt.Sprintf("bulkhead: `%s` is banned by %s. Do not look for another way to do the same: no other command, script or tool. "+
		"Tell the user what you wanted to run and leave it to them, then go on with the rest of the task.", r.Pattern, whose)
}

// judge is the shell.Judge of this module. It goes on after an ask, since a
// denial may follow.
type judge struct {
	m   *Module
	out *core.Decision
	// seen are the aliases this command came from.
	seen   []string
	around *surroundings
}

func (j judge) add(d core.Decision) bool {
	*j.out = core.Strictest(*j.out, d)
	return j.out.Verdict == core.Deny
}

func (j judge) Start(l shell.Line, c shell.Call) bool {
	if j.add(j.m.command(c)) {
		return true
	}
	j.around.enter(c)
	if j.m.allows(c) {
		return false
	}
	// The first question is the one shown, so there is no need for another.
	if j.m.destructive && j.out.Verdict < core.Ask {
		j.add(j.destroys(l, c))
	}
	return j.aliases(l, c)
}

// Unparsed looks for the words of a rule anywhere in the text.
func (j judge) Unparsed(_ shell.Line, words []string) bool {
	args := make([]shell.Arg, len(words))
	for i, w := range words {
		args[i] = shell.Arg{Text: w, Lit: true}
	}
	for i := range args {
		c := shell.Call{Name: shell.CommandOf(args[i:]), Args: args[i+1:]}
		if j.add(j.m.command(c)) {
			return true
		}
		// Where the targets end is not known, so none is looked at.
		if d, ok := deletes(c); ok && j.m.destructive && !j.m.allows(c) {
			j.add(ask(d.rule, "this may be `"+d.rule+"`"+cannotTell))
		}
	}
	return false
}

func (j judge) TooDeep(what string) bool {
	if len(j.m.deny)+len(j.m.ask) == 0 {
		return j.add(ask(ruleNesting, "the command nests "+what+" too deeply to tell whether it deletes anything for good"))
	}
	return j.add(core.Decision{
		Verdict: core.Deny, Module: Name, Rule: ruleNesting,
		Reason: "bulkhead: the command nests " + what + " too deeply to check it against the rules about commands",
	})
}

func (j judge) File(shell.Line, *syntax.File) func(shell.Walker, syntax.Node) shell.Step {
	return func(shell.Walker, syntax.Node) shell.Step { return shell.Step{} }
}

func (j judge) Run(_ shell.Line, c shell.Call) bool {
	j.around.leave(c)
	return false
}

func (j judge) Input(shell.Line, []shell.Arg, int, string) bool { return false }

func (j judge) Contents(shell.Line, string) []string { return nil }
