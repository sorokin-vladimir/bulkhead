package shell

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Line is a command line where it runs: the folder and the environment, and
// what the line itself has changed of them so far.
type Line struct {
	Cwd  string
	Home string
	// Environ is the environment the line starts in, as KEY=VALUE.
	Environ []string
	// Temp is the path $(mktemp) stands for; unknown when empty.
	Temp string

	// dirs are the directories the line has moved to so far; an empty one
	// stands for a directory that cannot be told from the text.
	dirs []string
	// here is dirs without the moves of subshells that are over.
	here []string
	// native makes cd read the paths of Git Bash, as Native does.
	native bool
	// vars is set while a line is walked.
	vars *variables
}

const (
	// Unknown stands in an expanded word for what the text does not tell,
	// such as the output of a command. No path or command holds it.
	Unknown = "\x00"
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
}

// Dirs are the directories the line has moved to so far. An empty one cannot
// be told from the text.
func (l Line) Dirs() []string { return l.dirs }

// Dir is the one directory the line is in by now, or empty when the text does
// not tell it. Dirs is for who would rather look at too many.
func (l Line) Dir() string {
	if n := len(l.here); n > 0 {
		return l.here[n-1]
	}
	return l.Cwd
}

// goes returns l.here after x. Of several directories none is known to be the
// one, and neither is that of a popd.
func (l Line) goes(x *syntax.CallExpr) []string {
	if len(x.Args) == 0 {
		return l.here
	}
	if name, _ := Literal(x.Args[0]); name == "popd" {
		return append(slices.Clone(l.here), "")
	}
	at := l
	at.dirs, at.native = l.here, true
	out := at.moved(x)
	if len(out) > len(l.here)+1 {
		out = append(out, "")
	}
	return out
}

// Native is p as the system knows it. Only on Windows is it another one: Git
// Bash has /c/Users for C:\Users, and /tmp for the folder in TEMP.
func (l Line) Native(p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	temp, _ := l.Environment("TEMP")
	return fromGitBash(p, temp)
}

func fromGitBash(p, temp string) string {
	if p == "/tmp" || strings.HasPrefix(p, "/tmp/") {
		if temp == "" {
			return p
		}
		return filepath.ToSlash(temp) + p[len("/tmp"):]
	}
	if len(p) < 2 || p[0] != '/' || len(p) > 2 && p[2] != '/' {
		return p
	}
	if c := p[1] | 0x20; c < 'a' || c > 'z' {
		return p
	}
	// Without a slash C: is the folder that drive is in.
	return p[1:2] + ":/" + strings.TrimPrefix(p[2:], "/")
}

// rooted tells whether p starts from a root that is not one of the system's,
// as /usr does in Git Bash.
func rooted(p string) bool { return strings.HasPrefix(p, "/") && !filepath.IsAbs(p) }

// Lost tells whether p is in a folder of the shell's own that the system has
// elsewhere.
func (l Line) Lost(p string) bool { return rooted(l.Native(p)) }

// Show is text for a person or the agent: values from the environment of at
// least shortest characters go by their names, as they may be secrets.
func (l Line) Show(text string, shortest int) string {
	shown := l.Shown()
	values := make([]string, 0, len(shown))
	for v := range shown {
		// Shorter ones are no secret and would garble the text.
		if len(v) >= shortest {
			values = append(values, v)
		}
	}
	slices.SortFunc(values, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for _, v := range values {
		text = strings.ReplaceAll(text, v, "$"+shown[v])
	}
	return strings.ReplaceAll(text, Unknown, "...")
}

// Shown maps the values taken from the environment so far to their names.
func (l Line) Shown() map[string]string {
	if l.vars == nil {
		return nil
	}
	return l.vars.shown
}

// Learned is the line after everything f sets. What it learns stays out of l.
func (l Line) Learned(f *syntax.File) Line {
	vars := *l.vars
	vars.assigned = maps.Clone(vars.assigned)
	l.vars = &vars
	syntax.Walk(f, func(n syntax.Node) bool {
		l.learn(n)
		return true
	})
	return l
}

// Abs is p from the root on. It is not cleaned: whether a ".." can be folded
// depends on the links before it.
func (l Line) Abs(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		return l.Home + p[1:]
	}
	if filepath.IsAbs(p) {
		return p
	}
	return l.Cwd + string(filepath.Separator) + p
}

// maxSteps is how many commands are judged on one line, each reading of a
// nested one counted. The readings multiply with the nesting, and a line made
// for it could keep the hook busy until the host gives up on it.
const maxSteps = 2000

// tired counts one more command and reports whether it is one too many.
func (l Line) tired() bool {
	if l.vars == nil {
		return false
	}
	l.vars.steps++
	return l.vars.steps > maxSteps
}

// Expand lists the values a word may have. A part that cannot be told is
// unknown.
func (l Line) Expand(w *syntax.Word) []string {
	if w == nil {
		return []string{""}
	}
	return l.expandParts(w.Parts, "")
}

// expandParts joins the values of the parts; escapable is what a backslash
// escapes in them, as unescape takes it.
func (l Line) expandParts(parts []syntax.WordPart, escapable string) []string {
	out := []string{""}
	for _, part := range parts {
		var values []string
		switch p := part.(type) {
		case *syntax.Lit:
			values = []string{unescape(p.Value, escapable)}
		case *syntax.SglQuoted:
			values = []string{quoted(p)}
		case *syntax.DblQuoted:
			values = l.expandParts(p.Parts, "\"\\$`\n")
		case *syntax.ParamExp:
			values = l.param(p)
		case *syntax.CmdSubst:
			values = []string{Unknown}
			if file, ok := l.located(p); ok {
				values = []string{file}
			} else if l.Temp != "" && makesTemp(p) {
				values = []string{l.Temp}
			}
		default:
			values = []string{Unknown}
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
func (l Line) param(p *syntax.ParamExp) []string {
	if p.Param == nil || p.Flags != nil || p.Excl || p.Length || p.Width || p.IsSet ||
		p.Slice != nil || p.Repl != nil || p.Names != 0 || len(p.Modifiers) > 0 {
		return []string{Unknown}
	}
	values, known := l.value(p.Param.Value)
	if p.Exp != nil {
		switch p.Exp.Op {
		case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
			if !known {
				values = nil
			}
			return append(slices.Clone(values), l.Expand(p.Exp.Word)...)
		}
		return []string{Unknown}
	}
	return values
}

// value lists what a variable may hold. One that nothing sets is empty in the
// shell, but it may also come from a place the hook does not see.
func (l Line) value(name string) (values []string, known bool) {
	if l.vars != nil {
		if v := l.vars.assigned[name]; len(v) > 0 {
			return v, true
		}
	}
	// A shell on Windows has these two with slashes. With backslashes a nested
	// shell would take them for escapes, and the path would be lost.
	switch name {
	case "HOME":
		return []string{filepath.ToSlash(l.Home)}, true
	case "PWD":
		if len(l.dirs) == 0 {
			return []string{filepath.ToSlash(l.Cwd)}, true
		}
		if dir := l.dirs[len(l.dirs)-1]; dir != "" {
			return []string{filepath.ToSlash(dir)}, true
		}
		return []string{Unknown}, true
	case "OLDPWD":
		return []string{Unknown}, true
	}
	if first := name[0]; first != '_' && (first < 'A' || first > 'Z') && (first < 'a' || first > 'z') {
		return []string{Unknown}, true // $1, $@, $?
	}
	if v, ok := l.Environment(name); ok {
		if l.vars != nil {
			l.vars.shown[v] = name
		}
		return []string{v}, true
	}
	return []string{Unknown, ""}, false
}

// learn notes the values a node of the command line gives to variables.
func (l Line) learn(n syntax.Node) {
	switch x := n.(type) {
	case *syntax.ForClause:
		if loop, ok := x.Loop.(*syntax.WordIter); ok && loop.Name != nil {
			for _, item := range loop.Items {
				l.set(loop.Name.Value, l.Expand(item))
			}
		}
	case *syntax.CallExpr:
		for _, a := range x.Assigns {
			l.assign(a)
		}
	case *syntax.DeclClause:
		for _, a := range x.Args {
			l.assign(a)
		}
	}
}

// assign notes the value an assignment gives.
func (l Line) assign(a *syntax.Assign) {
	if a.Naked || a.Name == nil {
		return
	}
	var values []string
	if a.Array != nil {
		for _, e := range a.Array.Elems {
			values = append(values, l.Expand(e.Value)...)
		}
	} else {
		values = l.Expand(a.Value)
	}
	if a.Append {
		old, _ := l.value(a.Name.Value)
		for _, head := range old {
			for _, tail := range slices.Clone(values) {
				values = append(values, head+tail)
			}
		}
	}
	l.set(a.Name.Value, values)
}

func (l Line) set(name string, values []string) {
	for _, v := range values {
		if list := l.vars.assigned[name]; len(list) < maxAlternatives && !slices.Contains(list, v) {
			l.vars.assigned[name] = append(list, v)
		}
	}
}

// heredoc lists the values of a heredoc's body, whose text has no quotes to
// take off.
func (l Line) heredoc(w *syntax.Word) []string {
	if w == nil {
		return nil
	}
	out := []string{""}
	for _, part := range w.Parts {
		values := []string{Unknown}
		switch p := part.(type) {
		case *syntax.Lit:
			values = []string{p.Value}
		case *syntax.ParamExp:
			values = l.param(p)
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

// Readings lists the ways to read the arguments of a call: one, unless a
// variable in it has several values.
func (l Line) Readings(words []*syntax.Word) [][]Arg {
	words = braces(words)
	n := 1
	values := make([][]string, len(words))
	for i, w := range words {
		values[i] = l.Expand(w)
		n = max(n, len(values[i]))
	}
	out := make([][]Arg, n)
	for r := range out {
		for i, w := range words {
			text := values[i][min(r, len(values[i])-1)]
			_, plain := Literal(w)
			texts := []string{text}
			// bash splits an unquoted variable into words.
			if _, bare := w.Parts[0].(*syntax.ParamExp); bare && len(w.Parts) == 1 && strings.ContainsAny(text, " \t\n") {
				texts = strings.Fields(text)
			}
			for _, t := range texts {
				a := Arg{Text: t, Lit: true, Expanded: !plain}
				if strings.Contains(t, Unknown) {
					a = Arg{Partial: t, Expanded: true}
				}
				out[r] = append(out[r], a)
			}
		}
	}
	return out
}

// moved returns l.dirs extended by the target of x when x is a cd or pushd.
func (l Line) moved(x *syntax.CallExpr) []string {
	if len(x.Args) == 0 {
		return l.dirs
	}
	if name, ok := Literal(x.Args[0]); !ok || (name != "cd" && name != "pushd") {
		return l.dirs
	}
	words := x.Args[1:]
	for len(words) > 0 {
		if option, ok := Literal(words[0]); !ok || option != "--" && option != "-P" && option != "-L" {
			break
		}
		words = words[1:]
	}
	out := slices.Clone(l.dirs)
	targets := []string{"~"}
	switch len(words) {
	case 0:
	case 1:
		targets = l.Expand(words[0])
	default:
		return append(out, "")
	}
	for _, target := range targets {
		dir := ""
		if target == "~" {
			out = append(out, l.Home)
		}
		// "-" and "~user" need the shell's state to resolve.
		known := strings.HasPrefix(target, "~/") || !strings.HasPrefix(target, "~") && !strings.HasPrefix(target, "-")
		if target != "" && known && !strings.Contains(target, Unknown) {
			dir = l.from(target)
		}
		out = append(out, dir)
	}
	return out
}

// from resolves a cd target against the directory the line is in by now; it
// is empty when that directory is unknown.
func (l Line) from(target string) string {
	if l.native {
		if target = l.Native(target); rooted(target) {
			return ""
		}
	}
	if len(l.dirs) == 0 || filepath.IsAbs(target) || strings.HasPrefix(target, "~/") {
		// Unlike other commands, cd folds ".." in the text of the path.
		return filepath.Clean(l.Abs(target))
	}
	last := l.dirs[len(l.dirs)-1]
	if last == "" {
		return ""
	}
	return filepath.Join(last, target)
}

// located is the value of $(which NAME) and $(command -v NAME): the file the
// name runs, looked up as the shell does.
func (l Line) located(x *syntax.CmdSubst) (string, bool) {
	if len(x.Stmts) != 1 {
		return "", false
	}
	call, ok := x.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return "", false
	}
	var words []string
	for _, w := range call.Args {
		s, ok := Literal(w)
		if !ok {
			return "", false
		}
		words = append(words, s)
	}
	name := words[len(words)-1]
	switch CommandName(words[0]) {
	case "which", "whence":
	case "command":
		if words[1] != "-v" {
			return "", false
		}
	case "type":
		if words[1] != "-p" && words[1] != "-P" {
			return "", false
		}
	default:
		return "", false
	}
	if strings.ContainsAny(name, `/\`) {
		return name, true
	}
	pathList, _ := l.Environment("PATH")
	for _, dir := range filepath.SplitList(pathList) {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

// makesTemp tells whether x is $(mktemp ...): a file or folder that is new,
// wherever it is.
func makesTemp(x *syntax.CmdSubst) bool {
	if len(x.Stmts) != 1 {
		return false
	}
	call, ok := x.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	name, ok := Literal(call.Args[0])
	return ok && (CommandName(name) == "mktemp" || CommandName(name) == "gmktemp")
}

// Environment is a variable of the hook's environment.
func (l Line) Environment(name string) (string, bool) {
	for _, kv := range slices.Backward(l.Environ) {
		if n, v, _ := strings.Cut(kv, "="); n == name {
			return v, true
		}
	}
	return "", false
}
