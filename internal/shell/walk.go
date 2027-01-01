// Package shell finds the commands a command line runs: through lists and
// pipes, in substitutions and nested shells, behind wrappers such as sudo and
// xargs. What to think of a command is up to a Judge.
package shell

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxDepth = 8

// Judge looks at the parts of a command line. A method that returns true has
// made up its mind, and nothing more of the line is looked at.
type Judge interface {
	// File sees the whole of each parsed text before its commands, and
	// returns what to do at every node of it, before the node is followed.
	File(l Line, f *syntax.File) func(w Walker, n syntax.Node) Step
	// Start sees every command, wrappers such as sudo included, before the
	// commands inside it.
	Start(l Line, c Call) bool
	// Run sees every command but plain wrappers, after those inside it.
	Run(l Line, c Call) bool
	// Input sees a text that args[at] gets on its standard input. A shell
	// never comes here: it runs the text.
	Input(l Line, args []Arg, at int, text string) bool
	// Contents is the text of a file a command reads, as far as it matters.
	Contents(l Line, file string) []string
	// Unparsed sees the words of a text that is no shell syntax.
	Unparsed(l Line, words []string) bool
	// TooDeep is told when what nests too deeply to follow.
	TooDeep(what string) bool
}

// Call is one command with its arguments.
type Call struct {
	Name string
	// Word is the name as the line has it, with its folder if any.
	Word string
	Args []Arg
	// Vars are the variables in the words of the call.
	Vars []string
}

// Step is what a Judge does at a node.
type Step struct {
	// Stop ends the walk, as its methods do.
	Stop bool
	// Skip leaves the node and all in it alone.
	Skip bool
	// Judge, when not nil, takes over for the command at this node.
	Judge Judge
}

// Walker follows a command line for a Judge.
type Walker struct {
	Line  Line
	judge Judge
	depth int
}

// Walk shows j the commands of cmd, and reports whether j stopped.
func Walk(cmd string, l Line, j Judge) bool {
	l.vars = &variables{assigned: map[string][]string{}, shown: map[string]string{}}
	return Walker{Line: l, judge: j}.command(cmd)
}

// Follow shows j the command x, in place of the judge so far.
func (w Walker) Follow(x *syntax.CallExpr, j Judge) bool {
	w.judge = j
	return w.call(x)
}

func (w Walker) deeper() Walker {
	w.depth++
	return w
}

func (w Walker) command(cmd string) bool {
	if w.depth > maxDepth {
		return w.judge.TooDeep("shells")
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		return w.judge.Unparsed(w.Line, strings.Fields(cmd))
	}
	visit := w.judge.File(w.Line, file)
	stop := false
	// open has, for each node being walked, where the line was before it, if
	// it comes back there after the node.
	type back struct {
		to   []string
		does bool
	}
	var open []back
	syntax.Walk(file, func(n syntax.Node) bool {
		if stop {
			return false
		}
		if n == nil {
			if last := open[len(open)-1]; last.does {
				w.Line.here = last.to
			}
			open = open[:len(open)-1]
		}
		w.Line.learn(n)
		step := visit(w, n)
		if stop = step.Stop; stop || step.Skip {
			return false
		}
		if n != nil {
			open = append(open, back{w.Line.here, ownFolder(n)})
		}
		switch x := n.(type) {
		case *syntax.Stmt:
			stop = w.stmt(x)
		case *syntax.BinaryCmd:
			stop = w.pipe(x)
		case *syntax.CallExpr:
			by := w.judge
			if step.Judge != nil {
				by = step.Judge
			}
			stop = w.Follow(x, by)
			w.Line.dirs, w.Line.here = w.Line.moved(x), w.Line.goes(x)
		}
		return true
	})
	return stop
}

// ownFolder tells whether a cd inside n does not move what comes after n: it
// runs in a shell of its own, or, in a function, not yet.
func ownFolder(n syntax.Node) bool {
	switch x := n.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.FuncDecl:
		return true
	case *syntax.Stmt:
		return x.Background
	}
	return false
}

func (w Walker) call(x *syntax.CallExpr) bool {
	var vars []string
	for _, word := range x.Args {
		vars = append(vars, params(word)...)
	}
	return slices.ContainsFunc(w.Line.Readings(x.Args), func(args []Arg) bool { return w.args(args, vars) })
}

func (w Walker) args(args []Arg, vars []string) bool {
	if len(args) == 0 {
		return false
	}
	c := Call{Name: CommandOf(args), Word: args[0].Text, Args: args[1:], Vars: vars}
	if w.judge.Start(w.Line, c) {
		return true
	}
	if stop, done := w.inside(c); stop || done {
		return stop
	}
	return w.judge.Run(w.Line, c)
}

// Commands inside commands: what a wrapper starts, what a shell gets as text,
// as a heredoc or through a pipe.

// Shells are the commands that run a text as a command line.
var Shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true}

var (
	// wrappers start the command that follows their options.
	wrappers = map[string]bool{
		"sudo": true, "doas": true, "nohup": true, "nice": true, "ionice": true, "time": true, "command": true,
		"builtin": true, "exec": true, "stdbuf": true, "setsid": true, "caffeinate": true, "timeout": true, "gtimeout": true,
		"xargs": true, "gxargs": true,
	}
	// carriers start the command after their "--".
	carriers = map[string]bool{
		"mise": true, "asdf": true, "direnv": true, "nix": true, "op": true, "doppler": true, "uv": true,
		"poetry": true, "npx": true, "npm": true, "pnpm": true, "yarn": true, "bundle": true, "dotenv": true,
	}
	// lineTakers run each of their arguments as a command line.
	lineTakers = map[string]bool{
		"watch": true, "ssh": true, "su": true, "script": true, "parallel": true, "entr": true,
		"hyperfine": true, "tmux": true, "screen": true, "flock": true,
	}
	// starters are line takers that also start the command in their words,
	// after so many words of their own: ssh HOST git status.
	starters = map[string]int{"watch": 0, "entr": 0, "parallel": 0, "ssh": 1, "flock": 1}
	// textTakers only print or search their arguments, or keep them.
	textTakers = map[string]bool{"echo": true, "printf": true, "print": true, "git": true, "grep": true, "rg": true, "gh": true}
	// envValues are the env options that take the next argument.
	envValues = map[string]bool{"-u": true, "--unset": true, "-C": true, "--chdir": true, "-P": true}
	// findStarts are the options of find and fd that a command follows.
	findStarts = []string{"-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch"}
)

// unset is a variable nothing sets, for what the text does not tell.
const unset = "${__bulkhead_unknown}"

// reparse is a partly known text as a command line.
func (a Arg) reparse() string {
	if a.Lit {
		return a.Text
	}
	return strings.ReplaceAll(a.Partial, Unknown, unset)
}

// Quoted is the argument as a word of a command line.
func (a Arg) Quoted() string {
	if !a.Lit {
		return `"` + unset + `"`
	}
	return "'" + strings.ReplaceAll(a.Text, "'", `'\''`) + "'"
}

// inside follows the commands that c starts or runs as text. done is true
// when c is nothing but a wrapper, and is judged with that.
func (w Walker) inside(c Call) (stop, done bool) {
	if w.depth > maxDepth || w.Line.tired() {
		return w.judge.TooDeep("commands"), true
	}
	name, rest := c.Name, c.Args
	switch {
	case name == "command" && len(rest) > 0 && (ShortFlag(rest[0].Text, 'v') || ShortFlag(rest[0].Text, 'V')):
		// It only tells where the command is.
		return false, true
	case wrappers[name]:
		if name == "timeout" || name == "gtimeout" {
			rest = afterDuration(rest)
		}
		return w.anyStart(rest, c.Vars), true
	case name == "env":
		return w.env(rest, c.Vars)
	case Shells[name]:
		for _, script := range scripts(rest) {
			if w.deeper().command(script.reparse()) {
				return true, true
			}
		}
	case name == "eval":
		var parts []string
		for _, a := range rest {
			parts = append(parts, a.reparse())
		}
		return w.deeper().command(strings.Join(parts, " ")), true
	case name == "find" || name == "fd":
		for i, a := range rest {
			if slices.Contains(findStarts, a.Text) {
				end := i + 1
				for end < len(rest) && rest[end].Text != ";" && rest[end].Text != "+" {
					end++
				}
				if w.deeper().args(rest[i+1:end], c.Vars) {
					return true, true
				}
			}
		}
	case lineTakers[name]:
		for _, a := range rest {
			if strings.ContainsAny(a.Text, " \t\n;|&") && w.deeper().command(a.Text) {
				return true, true
			}
		}
		if before, ok := starters[name]; ok && w.startAfter(rest, before, c.Vars) {
			return true, true
		}
	case name == "trap":
		if i := slices.IndexFunc(rest, func(a Arg) bool { return !a.Lit || !strings.HasPrefix(a.Text, "-") }); i >= 0 {
			return w.deeper().command(rest[i].reparse()), true
		}
	}
	if textTakers[name] || Shells[name] {
		return false, false
	}
	for i, a := range rest {
		if a.Text == "--" && carriers[name] && w.deeper().args(rest[i+1:], c.Vars) {
			return true, true
		}
		// docker exec app sh -c "..."
		if a.Lit && Shells[CommandName(a.Text)] && len(scripts(rest[i+1:])) > 0 && w.deeper().args(rest[i:], c.Vars) {
			return true, true
		}
	}
	return false, false
}

// anyStart follows the command after a wrapper's options. Which options take
// a value is not known, so each word that may be the command counts as one.
func (w Walker) anyStart(rest []Arg, vars []string) bool {
	afterOption := false
	for i, a := range rest {
		if a.Lit && strings.HasPrefix(a.Text, "-") && a.Text != "-" {
			afterOption = a.Text != "--"
			continue
		}
		if w.deeper().args(rest[i:], vars) {
			return true
		}
		if !afterOption {
			break
		}
		afterOption = false
	}
	return false
}

// startAfter follows the command after some words of the starter's own. Any
// option may take one more word, so the command may start that much later.
func (w Walker) startAfter(rest []Arg, own int, vars []string) bool {
	latest, words := own, 0
	for i, a := range rest {
		if a.Lit && strings.HasPrefix(a.Text, "-") {
			latest++
			continue
		}
		if words >= own && w.deeper().args(rest[i:], vars) {
			return true
		}
		if words++; words > latest {
			break
		}
	}
	return false
}

// afterDuration drops the first argument that is no option: a time such as
// 5 or 1.5m.
func afterDuration(rest []Arg) []Arg {
	i := 0
	for i < len(rest) && strings.HasPrefix(rest[i].Text, "-") {
		if slices.Contains([]string{"-s", "-k", "--signal", "--kill-after"}, rest[i].Text) {
			i++
		}
		i++
	}
	return rest[min(i+1, len(rest)):]
}

// env follows the command env starts. Without one env is a command of its
// own, which prints everything.
func (w Walker) env(rest []Arg, vars []string) (stop, done bool) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case envValues[a.Text]:
			i++
		case a.Text == "-S" || a.Text == "--split-string":
			if i+1 < len(rest) {
				return w.deeper().command(rest[i+1].reparse()), true
			}
		case strings.HasPrefix(a.Text, "--split-string="):
			return w.deeper().command(strings.TrimPrefix(a.Text, "--split-string=")), true
		case a.Lit && strings.HasPrefix(a.Text, "-S") && len(a.Text) > 2:
			return w.deeper().command(a.Text[2:]), true
		case a.Lit && strings.HasPrefix(a.Text, "-"):
		case strings.Contains(a.Text+a.Partial, "=") && !strings.HasPrefix(a.Text+a.Partial, "="):
		default:
			return w.deeper().args(rest[i:], vars), true
		}
	}
	return false, false
}

// scripts are the arguments a shell may take for the text of -c: the option
// may come with others, as in -lc, and -o takes a value.
func scripts(rest []Arg) []Arg {
	at := slices.IndexFunc(rest, func(a Arg) bool { return ShortFlag(a.Text, 'c') })
	if at < 0 {
		return nil
	}
	var out []Arg
	for _, a := range rest[at+1:] {
		if a.Lit && (strings.HasPrefix(a.Text, "-") || strings.HasPrefix(a.Text, "+")) {
			continue
		}
		if out = append(out, a); len(out) == 2 {
			break
		}
	}
	return out
}

// stmt follows the text a statement gives a command to read.
func (w Walker) stmt(x *syntax.Stmt) bool {
	for _, r := range x.Redirs {
		var texts []string
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			texts = w.Line.heredoc(r.Hdoc)
		case syntax.WordHdoc:
			texts = w.Line.Expand(r.Word)
		case syntax.RdrIn:
			for _, file := range w.Line.Expand(r.Word) {
				texts = append(texts, w.judge.Contents(w.Line, file)...)
			}
		}
		if w.reads(x.Cmd, texts) {
			return true
		}
	}
	return false
}

// pipe follows echo "..." | sh. What other commands write is not known.
func (w Walker) pipe(x *syntax.BinaryCmd) bool {
	if x.Op != syntax.Pipe && x.Op != syntax.PipeAll {
		return false
	}
	from := x.X
	if inner, ok := from.Cmd.(*syntax.BinaryCmd); ok && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) {
		from = inner.Y
	}
	call, ok := from.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	var texts []string
	for _, args := range w.Line.Readings(call.Args) {
		if len(args) > 0 && CommandOf(args) == "cat" {
			// cat <<EOF | sh
			for _, r := range from.Redirs {
				if r.Hdoc != nil {
					texts = append(texts, w.Line.heredoc(r.Hdoc)...)
				}
			}
		}
		if len(args) == 0 || !slices.Contains([]string{"echo", "printf", "print"}, CommandOf(args)) {
			continue
		}
		var words []string
		for _, a := range args[1:] {
			words = append(words, a.reparse())
		}
		texts = append(texts, strings.ReplaceAll(strings.Join(words, " "), `\n`, "\n"))
	}
	return w.reads(x.Y.Cmd, texts)
}

// reads follows cmd with one of texts on its standard input.
func (w Walker) reads(cmd syntax.Command, texts []string) bool {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok || len(texts) == 0 {
		return false
	}
	for _, args := range w.Line.Readings(call.Args) {
		for i, a := range args {
			name := CommandName(a.Text)
			for _, text := range texts {
				if Shells[name] {
					if w.deeper().command(Arg{Partial: text}.reparse()) {
						return true
					}
				} else if w.judge.Input(w.Line, args, i, text) {
					return true
				}
			}
			// Only a wrapper may stand before the command.
			if i == 0 && !wrappers[name] && name != "env" && !lineTakers[name] {
				break
			}
		}
	}
	return false
}
