package secrets

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// notes are kept while one command line is judged.
type notes struct {
	// matched keeps what the rules said about a path: the same few come up
	// again and again on a line, and each look resolves links on the disk.
	matched map[string]match
	// traced is set once a shell on the line prints the commands it runs.
	traced bool
}

type match struct {
	rule rules.Rule
	ok   bool
}

// Command decides whether a shell command may run.
func Command(cmd string, c Context) Decision {
	c.notes = &notes{matched: map[string]match{}}
	var d Decision
	shell.Walk(cmd, shell.Line{Cwd: c.Cwd, Home: c.Home, Environ: c.Environ}, judge{c, &d})
	return d
}

// judge is the shell.Judge of this module. It stops at the first denial and
// leaves it in out.
type judge struct {
	c   Context
	out *Decision
}

func (j judge) stop(d Decision) bool {
	if d.Deny {
		*j.out = d
	}
	return d.Deny
}

// at is the context at the place the line has got to.
func (j judge) at(l shell.Line) Context {
	c := j.c
	c.line = l
	return c
}

func (j judge) TooDeep(what string) bool {
	return j.stop(deny("the command nests " + what + " too deeply to check"))
}

func (j judge) Unparsed(l shell.Line, words []string) bool { return j.stop(j.at(l).words(words)) }

func (j judge) Contents(l shell.Line, file string) []string { return j.at(l).diffIn(file) }

func (j judge) File(l shell.Line, f *syntax.File) func(shell.Walker, syntax.Node) shell.Step {
	sent, refused := j.at(l).held(f)
	var naming syntax.Command
	return func(w shell.Walker, n syntax.Node) (step shell.Step) {
		c := j.at(w.Line)
		switch x := n.(type) {
		case *syntax.Stmt:
			if c.listsNames(x) {
				naming = x.Cmd
			}
		case *syntax.Redirect:
			step.Stop = j.stop(c.redirect(x))
		case *syntax.CallExpr:
			by := j
			by.c.naming = naming == syntax.Command(x)
			step.Judge = by
			sent = append(sent, c.sentByCurl(x)...)
		case *syntax.CmdSubst:
			if slices.Contains(sent, x) {
				by := j
				by.c.sent = true
				return shell.Step{Stop: w.Follow(x.Stmts[0].Cmd.(*syntax.CallExpr), by), Skip: true}
			}
			if slices.Contains(refused, x) {
				step.Stop = j.stop(deny(heldReason))
			}
		case *syntax.DeclClause:
			step.Stop = j.stop(declaration(x))
		}
		return step
	}
}

// Start notes a trace and never stops.
func (j judge) Start(l shell.Line, call shell.Call) bool {
	j.at(l).notesTrace(call.Name, call.Args)
	return false
}

func (j judge) Run(l shell.Line, call shell.Call) bool { return j.stop(j.at(l).run(call)) }

func (j judge) Input(l shell.Line, args []shell.Arg, at int, text string) bool {
	c := j.at(l)
	name := shell.CommandName(args[at].Text)
	switch {
	case interpreter.MatchString(name):
		return j.stop(c.code(text))
	case name == "patch", name == "git" && at+1 < len(args) && appliesDiff(args[at+1:]):
		return j.stop(c.diff(text, args))
	}
	return false
}

// redirect judges the files a redirection opens.
func (c Context) redirect(x *syntax.Redirect) Decision {
	for _, s := range c.line.Expand(x.Word) {
		if strings.Contains(s, shell.Unknown) && !partialPath(s) {
			continue
		}
		if x.Op == syntax.RdrIn || x.Op == syntax.RdrInOut {
			if d := c.path(s); d.Deny {
				return d
			}
		}
		if writeRedirects[x.Op] {
			if d := c.editPath(s); d.Deny {
				return d
			}
		}
	}
	return Decision{}
}

// rule asks the rules about a path, once per command line and kind of
// question.
func (c Context) rule(abs string, kind byte, ask func(string) (rules.Rule, bool)) (rules.Rule, bool) {
	if c.notes == nil {
		return ask(abs)
	}
	key := string(kind) + abs
	m, known := c.notes.matched[key]
	if !known {
		m.rule, m.ok = ask(abs)
		c.notes.matched[key] = m
	}
	return m.rule, m.ok
}

// show is text for a denial: values from the environment go by their names.
func (c Context) show(text string) string {
	shown := c.line.Shown()
	values := make([]string, 0, len(shown))
	for v := range shown {
		// Shorter ones are no secret and would garble the text.
		if len(v) >= minSecret {
			values = append(values, v)
		}
	}
	slices.SortFunc(values, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for _, v := range values {
		text = strings.ReplaceAll(text, v, "$"+shown[v])
	}
	return strings.ReplaceAll(text, shell.Unknown, "...")
}

// partialPath reports whether a text with unknown parts still names a path
// worth checking: it needs a folder or a file name of its own.
func partialPath(s string) bool { return strings.Contains(s, "/") }

// program is the text an interpreter runs, when the argument at i is the
// option that takes it: -c, -e, or a group that ends in one, as in -Bc.
func program(rest []shell.Arg, i int) (shell.Arg, bool) {
	if i+1 >= len(rest) {
		return shell.Arg{}, false
	}
	flag := rest[i].Text
	group := len(flag) > 2 && flag[0] == '-' && flag[1] != '-' && strings.IndexByte("ceE", flag[len(flag)-1]) >= 0
	return rest[i+1], codeFlags[flag] || group
}

// printsEnvironment reports a ps that shows the environment of processes:
// an e among its options without a dash, or -E on macOS.
func printsEnvironment(rest []shell.Arg) bool {
	value := false
	for _, a := range rest {
		s := a.Text
		if value {
			value = false
			continue
		}
		if strings.HasPrefix(s, "-") {
			value = len(s) == 2 && strings.ContainsAny(s[1:], "opuUtgGCO")
			if shell.ShortFlag(s, 'E') {
				return true
			}
			continue
		}
		if psLetters.MatchString(s) && strings.Contains(s, "e") {
			return true
		}
	}
	return false
}

var psLetters = regexp.MustCompile(`^[A-Za-z]+$`)
