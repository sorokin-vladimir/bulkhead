package secrets

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

const (
	// unknown stands in an expanded word for what the text does not tell,
	// such as the output of a command. No path or command holds it.
	unknown = "\x00"
	// maxAlternatives is how many values of one word are followed.
	maxAlternatives = 16
)

// variables is what a command line tells about the shell's variables, on top
// of the environment. It is shared by the nested shells of one line.
type variables struct {
	// assigned holds every value the line gives a variable: which one counts
	// may depend on a condition or a loop.
	assigned map[string][]string
	// shown maps values taken from the environment to their names. A denial
	// quotes the path it is about, and such a value may be a secret.
	shown map[string]string
	// steps counts the commands judged so far.
	steps int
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

// rule asks the rules about a path, once per command line and kind of
// question.
func (c Context) rule(abs string, kind byte, ask func(string) (rules.Rule, bool)) (rules.Rule, bool) {
	if c.vars == nil {
		return ask(abs)
	}
	key := string(kind) + abs
	m, known := c.vars.matched[key]
	if !known {
		m.rule, m.ok = ask(abs)
		c.vars.matched[key] = m
	}
	return m.rule, m.ok
}

// maxSteps is how many commands are judged on one line, each reading of a
// nested one counted. The readings multiply with the nesting, and a line made
// for it could keep the hook busy until the host gives up on it.
const maxSteps = 2000

// tired counts one more command and reports whether it is one too many.
func (c Context) tired() bool {
	if c.vars == nil {
		return false
	}
	c.vars.steps++
	return c.vars.steps > maxSteps
}

// expand lists the values a word may have. A part that cannot be told is
// unknown.
func (c Context) expand(w *syntax.Word) []string {
	if w == nil {
		return []string{""}
	}
	return c.expandParts(w.Parts, "")
}

// expandParts joins the values of the parts; escapable is what a backslash
// escapes in them, as unescape takes it.
func (c Context) expandParts(parts []syntax.WordPart, escapable string) []string {
	out := []string{""}
	for _, part := range parts {
		var values []string
		switch p := part.(type) {
		case *syntax.Lit:
			values = []string{unescape(p.Value, escapable)}
		case *syntax.SglQuoted:
			values = []string{quoted(p)}
		case *syntax.DblQuoted:
			values = c.expandParts(p.Parts, "\"\\$`\n")
		case *syntax.ParamExp:
			values = c.param(p)
		case *syntax.CmdSubst:
			values = []string{unknown}
			if file, ok := c.located(p); ok {
				values = []string{file}
			}
		default:
			values = []string{unknown}
		}
		var next []string
		for _, head := range out {
			for _, tail := range values {
				if len(next) < maxAlternatives {
					next = append(next, head+tail)
				}
			}
		}
		out = next
	}
	return out
}

// param lists the values of $name, ${name} and ${name:-default}. An array
// gives any of its elements.
func (c Context) param(p *syntax.ParamExp) []string {
	if p.Param == nil || p.Flags != nil || p.Excl || p.Length || p.Width || p.IsSet ||
		p.Slice != nil || p.Repl != nil || p.Names != 0 || len(p.Modifiers) > 0 {
		return []string{unknown}
	}
	values, known := c.value(p.Param.Value)
	if p.Exp != nil {
		switch p.Exp.Op {
		case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
			if !known {
				values = nil
			}
			return append(slices.Clone(values), c.expand(p.Exp.Word)...)
		}
		return []string{unknown}
	}
	return values
}

// value lists what a variable may hold. One that nothing sets is empty in the
// shell, but it may also come from a place the hook does not see.
func (c Context) value(name string) (values []string, known bool) {
	if c.vars != nil {
		if v := c.vars.assigned[name]; len(v) > 0 {
			return v, true
		}
	}
	// A shell on Windows has these two with slashes. With backslashes a nested
	// shell would take them for escapes, and the path would be lost.
	switch name {
	case "HOME":
		return []string{filepath.ToSlash(c.Home)}, true
	case "PWD":
		if len(c.dirs) == 0 {
			return []string{filepath.ToSlash(c.Cwd)}, true
		}
		if dir := c.dirs[len(c.dirs)-1]; dir != "" {
			return []string{filepath.ToSlash(dir)}, true
		}
		return []string{unknown}, true
	case "OLDPWD":
		return []string{unknown}, true
	}
	if first := name[0]; first != '_' && (first < 'A' || first > 'Z') && (first < 'a' || first > 'z') {
		return []string{unknown}, true // $1, $@, $?
	}
	if v, ok := c.environment(name); ok {
		if c.vars != nil {
			c.vars.shown[v] = name
		}
		return []string{v}, true
	}
	return []string{unknown, ""}, false
}

// learn notes the values a node of the command line gives to variables.
func (c Context) learn(n syntax.Node) {
	switch x := n.(type) {
	case *syntax.ForClause:
		if loop, ok := x.Loop.(*syntax.WordIter); ok && loop.Name != nil {
			for _, item := range loop.Items {
				c.set(loop.Name.Value, c.expand(item))
			}
		}
	case *syntax.CallExpr:
		for _, a := range x.Assigns {
			c.assign(a)
		}
	case *syntax.DeclClause:
		for _, a := range x.Args {
			c.assign(a)
		}
	}
}

// assign notes the value an assignment gives.
func (c Context) assign(a *syntax.Assign) {
	if a.Naked || a.Name == nil {
		return
	}
	var values []string
	if a.Array != nil {
		for _, e := range a.Array.Elems {
			values = append(values, c.expand(e.Value)...)
		}
	} else {
		values = c.expand(a.Value)
	}
	if a.Append {
		old, _ := c.value(a.Name.Value)
		for _, head := range old {
			for _, tail := range slices.Clone(values) {
				values = append(values, head+tail)
			}
		}
	}
	c.set(a.Name.Value, values)
}

func (c Context) set(name string, values []string) {
	for _, v := range values {
		if list := c.vars.assigned[name]; len(list) < maxAlternatives && !slices.Contains(list, v) {
			c.vars.assigned[name] = append(list, v)
		}
	}
}

// show is text for a denial: values from the environment go by their names.
func (c Context) show(text string) string {
	if c.vars != nil {
		values := make([]string, 0, len(c.vars.shown))
		for v := range c.vars.shown {
			// Shorter ones are no secret and would garble the text.
			if len(v) >= minSecret {
				values = append(values, v)
			}
		}
		slices.SortFunc(values, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
		for _, v := range values {
			text = strings.ReplaceAll(text, v, "$"+c.vars.shown[v])
		}
	}
	return strings.ReplaceAll(text, unknown, "...")
}

// arg is one argument of a command in one of its readings.
type arg struct {
	text string
	// lit is true when the whole text is told; else text is empty and
	// partial holds it with its unknown parts.
	lit     bool
	partial string
	// expanded is true when variables took part.
	expanded bool
}

// readings lists the ways to read the arguments of a call: one, unless a
// variable in it has several values.
func (c Context) readings(words []*syntax.Word) [][]arg {
	words = braces(words)
	n := 1
	values := make([][]string, len(words))
	for i, w := range words {
		values[i] = c.expand(w)
		n = max(n, len(values[i]))
	}
	out := make([][]arg, n)
	for r := range out {
		for i, w := range words {
			text := values[i][min(r, len(values[i])-1)]
			_, plain := literal(w)
			texts := []string{text}
			// bash splits an unquoted variable into words.
			if _, bare := w.Parts[0].(*syntax.ParamExp); bare && len(w.Parts) == 1 && strings.ContainsAny(text, " \t\n") {
				texts = strings.Fields(text)
			}
			for _, t := range texts {
				a := arg{text: t, lit: true, expanded: !plain}
				if strings.Contains(t, unknown) {
					a = arg{partial: t, expanded: true}
				}
				out[r] = append(out[r], a)
			}
		}
	}
	return out
}

// partialPath reports whether a text with unknown parts still names a path
// worth checking: it needs a folder or a file name of its own.
func partialPath(s string) bool { return strings.Contains(s, "/") }
