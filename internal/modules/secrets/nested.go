package secrets

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Commands inside commands: what a wrapper starts, what a shell or an
// interpreter gets as text, as a heredoc or through a pipe.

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
	// textTakers only print or search their arguments, or keep them.
	textTakers = map[string]bool{"echo": true, "printf": true, "print": true, "git": true, "grep": true, "rg": true, "gh": true}
	// envValues are the env options that take the next argument.
	envValues = map[string]bool{"-u": true, "--unset": true, "-C": true, "--chdir": true, "-P": true}

	unprotectInCode = regexp.MustCompile(`(?i)\bbulkhead\b\W+(?:-\S+\W+)*unprotect\b`)
)

// reparse is a partly known text as a command line: its unknown parts become
// variables nothing sets.
func (a arg) reparse() string {
	if a.lit {
		return a.text
	}
	return strings.ReplaceAll(a.partial, unknown, "${__bulkhead_unknown}")
}

// inside judges the commands name starts or runs as text. done is true when
// the command is nothing but a wrapper, and is judged with that.
func (c Context) inside(name string, args []arg, vars []string, depth int) (d Decision, done bool) {
	if depth > maxDepth || c.tired() {
		return deny("the command nests commands too deeply to check"), true
	}
	rest := args[1:]
	switch {
	case name == "command" && len(rest) > 0 && (shortFlag(rest[0].text, 'v') || shortFlag(rest[0].text, 'V')):
		// It only tells where the command is.
		return Decision{}, true
	case wrappers[name]:
		if name == "timeout" || name == "gtimeout" {
			rest = afterDuration(rest)
		}
		return c.anyStart(rest, vars, depth), true
	case name == "env":
		return c.env(rest, vars, depth), true
	case shells[name]:
		for _, script := range scripts(rest) {
			if d := c.command(script.reparse(), depth+1); d.Deny {
				return d, true
			}
		}
	case name == "eval":
		var parts []string
		for _, a := range rest {
			parts = append(parts, a.reparse())
		}
		return c.command(strings.Join(parts, " "), depth+1), true
	case name == "find" || name == "fd":
		for i, a := range rest {
			if slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch"}, a.text) {
				end := i + 1
				for end < len(rest) && rest[end].text != ";" && rest[end].text != "+" {
					end++
				}
				if d := c.args(rest[i+1:end], vars, depth+1); d.Deny {
					return d, true
				}
			}
		}
	case lineTakers[name]:
		for _, a := range rest {
			if strings.ContainsAny(a.text, " \t\n;|&") {
				if d := c.command(a.text, depth+1); d.Deny {
					return d, true
				}
			}
		}
	}
	if textTakers[name] || shells[name] {
		return Decision{}, false
	}
	for i, a := range rest {
		if a.text == "--" && carriers[name] {
			if d := c.args(rest[i+1:], vars, depth+1); d.Deny {
				return d, true
			}
		}
		// docker exec app sh -c "...", mise exec -- bulkhead unprotect x
		switch inner := commandName(a.text); {
		case !a.lit:
		case inner == "bulkhead":
			if d := weakening(rest[i+1:]); d.Rule == ruleWeakens {
				return d, true
			}
		case shells[inner] && len(scripts(rest[i+1:])) > 0:
			if d := c.args(rest[i:], vars, depth+1); d.Deny {
				return d, true
			}
		}
	}
	return Decision{}, false
}

// anyStart judges the command after a wrapper's options. Which options take
// a value is not known, so each word that may be the command counts as one.
func (c Context) anyStart(rest []arg, vars []string, depth int) Decision {
	afterOption := false
	for i, a := range rest {
		if a.lit && strings.HasPrefix(a.text, "-") && a.text != "-" {
			afterOption = a.text != "--"
			continue
		}
		if d := c.args(rest[i:], vars, depth+1); d.Deny {
			return d
		}
		if !afterOption {
			break
		}
		afterOption = false
	}
	return Decision{}
}

// afterDuration drops the first argument that is no option: a time such as
// 5 or 1.5m.
func afterDuration(rest []arg) []arg {
	i := 0
	for i < len(rest) && strings.HasPrefix(rest[i].text, "-") {
		if slices.Contains([]string{"-s", "-k", "--signal", "--kill-after"}, rest[i].text) {
			i++
		}
		i++
	}
	return rest[min(i+1, len(rest)):]
}

// env judges env, which prints everything unless it starts a command.
func (c Context) env(rest []arg, vars []string, depth int) Decision {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case envValues[a.text]:
			i++
		case a.text == "-S" || a.text == "--split-string":
			if i+1 < len(rest) {
				return c.command(rest[i+1].reparse(), depth+1)
			}
		case strings.HasPrefix(a.text, "--split-string="):
			return c.command(strings.TrimPrefix(a.text, "--split-string="), depth+1)
		case a.lit && strings.HasPrefix(a.text, "-S") && len(a.text) > 2:
			return c.command(a.text[2:], depth+1)
		case a.lit && strings.HasPrefix(a.text, "-"):
		case strings.Contains(a.text+a.partial, "=") && !strings.HasPrefix(a.text+a.partial, "="):
		default:
			return c.args(rest[i:], vars, depth+1)
		}
	}
	return deny("env prints every environment variable, secrets included")
}

// scripts are the arguments a shell may take for the text of -c: the option
// may come with others, as in -lc, and -o takes a value.
func scripts(rest []arg) []arg {
	at := slices.IndexFunc(rest, func(a arg) bool { return shortFlag(a.text, 'c') })
	if at < 0 {
		return nil
	}
	var out []arg
	for _, a := range rest[at+1:] {
		if a.lit && (strings.HasPrefix(a.text, "-") || strings.HasPrefix(a.text, "+")) {
			continue
		}
		if out = append(out, a); len(out) == 2 {
			break
		}
	}
	return out
}

// shortFlag reports whether s is a group of short options with f in it.
func shortFlag(s string, f byte) bool {
	return len(s) > 1 && s[0] == '-' && s[1] != '-' && strings.IndexByte(s[1:], f) >= 0
}

// program is the text an interpreter runs, when the argument at i is the
// option that takes it: -c, -e, or a group that ends in one, as in -Bc.
func program(rest []arg, i int) (arg, bool) {
	if i+1 >= len(rest) {
		return arg{}, false
	}
	flag := rest[i].text
	group := len(flag) > 2 && flag[0] == '-' && flag[1] != '-' && strings.IndexByte("ceE", flag[len(flag)-1]) >= 0
	return rest[i+1], codeFlags[flag] || group
}

// stmt judges the text a statement gives a shell or an interpreter to read.
func (c Context) stmt(x *syntax.Stmt, depth int) Decision {
	for _, r := range x.Redirs {
		var texts []string
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			texts = c.heredoc(r.Hdoc)
		case syntax.WordHdoc:
			texts = c.expand(r.Word)
		}
		if d := c.reads(x.Cmd, texts, depth); d.Deny {
			return d
		}
	}
	return Decision{}
}

// pipe judges echo "..." | sh. What other commands write is not known.
func (c Context) pipe(x *syntax.BinaryCmd, depth int) Decision {
	if x.Op != syntax.Pipe && x.Op != syntax.PipeAll {
		return Decision{}
	}
	from := x.X
	if inner, ok := from.Cmd.(*syntax.BinaryCmd); ok && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) {
		from = inner.Y
	}
	call, ok := from.Cmd.(*syntax.CallExpr)
	if !ok {
		return Decision{}
	}
	var texts []string
	for _, args := range c.readings(call.Args) {
		if len(args) > 0 && commandOf(args) == "cat" {
			// cat <<EOF | sh
			for _, r := range from.Redirs {
				if r.Hdoc != nil {
					texts = append(texts, c.heredoc(r.Hdoc)...)
				}
			}
		}
		if len(args) == 0 || !slices.Contains([]string{"echo", "printf", "print"}, commandOf(args)) {
			continue
		}
		var words []string
		for _, a := range args[1:] {
			words = append(words, a.reparse())
		}
		texts = append(texts, strings.ReplaceAll(strings.Join(words, " "), `\n`, "\n"))
	}
	return c.reads(x.Y.Cmd, texts, depth)
}

// reads judges cmd with one of texts on its standard input.
func (c Context) reads(cmd syntax.Command, texts []string, depth int) Decision {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok || len(texts) == 0 {
		return Decision{}
	}
	for _, args := range c.readings(call.Args) {
		for i, a := range args {
			name := commandName(a.text)
			for _, text := range texts {
				var d Decision
				switch {
				case shells[name]:
					d = c.command(arg{partial: text}.reparse(), depth+1)
				case interpreter.MatchString(name):
					d = c.code(text)
				}
				if d.Deny {
					return d
				}
			}
			// Only a wrapper may stand before the shell.
			if i == 0 && !wrappers[name] && name != "env" && !lineTakers[name] {
				break
			}
		}
	}
	return Decision{}
}

// heredoc lists the values of a heredoc's body, whose text has no quotes to
// take off.
func (c Context) heredoc(w *syntax.Word) []string {
	if w == nil {
		return nil
	}
	out := []string{""}
	for _, part := range w.Parts {
		values := []string{unknown}
		switch p := part.(type) {
		case *syntax.Lit:
			values = []string{p.Value}
		case *syntax.ParamExp:
			values = c.param(p)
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

// maxBraces is how many words one word with braces is followed into.
const maxBraces = 64

// braces lists the words {a,b} and {1..3} make of w, as bash and zsh do.
func braces(words []*syntax.Word) []*syntax.Word {
	var out []*syntax.Word
	for _, w := range words {
		if !slices.ContainsFunc(w.Parts, func(p syntax.WordPart) bool {
			lit, ok := p.(*syntax.Lit)
			return ok && strings.Contains(lit.Value, "{")
		}) {
			out = append(out, w)
			continue
		}
		split := &syntax.Word{Parts: slices.Clone(w.Parts)}
		if !syntax.SplitBraces(split) {
			out = append(out, w)
			continue
		}
		made := [][]syntax.WordPart{nil}
		for _, part := range split.Parts {
			made = join2(made, bracePart(part))
		}
		for _, parts := range made {
			if len(parts) > 0 {
				out = append(out, &syntax.Word{Parts: parts})
			}
		}
	}
	return out
}

func bracePart(part syntax.WordPart) [][]syntax.WordPart {
	b, ok := part.(*syntax.BraceExp)
	if !ok {
		return [][]syntax.WordPart{{part}}
	}
	var out [][]syntax.WordPart
	if b.Sequence {
		for _, s := range sequence(b) {
			out = append(out, []syntax.WordPart{&syntax.Lit{Value: s}})
		}
		return out
	}
	for _, elem := range b.Elems {
		made := [][]syntax.WordPart{nil}
		for _, p := range elem.Parts {
			made = join2(made, bracePart(p))
		}
		out = append(out, made...)
	}
	return out
}

func join2(heads, tails [][]syntax.WordPart) [][]syntax.WordPart {
	var out [][]syntax.WordPart
	for _, h := range heads {
		for _, t := range tails {
			if len(out) < maxBraces {
				out = append(out, slices.Concat(h, t))
			}
		}
	}
	return out
}

// sequence lists the first values of {a..z} or {1..9}. A step is taken for
// one, which gives more values than there are.
func sequence(b *syntax.BraceExp) []string {
	if len(b.Elems) < 2 {
		return nil
	}
	from, _ := literal(b.Elems[0])
	to, _ := literal(b.Elems[1])
	show := strconv.Itoa
	a, errA := strconv.Atoi(from)
	z, errZ := strconv.Atoi(to)
	if errA != nil || errZ != nil {
		if len(from) != 1 || len(to) != 1 {
			return []string{unknown}
		}
		a, z = int(from[0]), int(to[0])
		show = func(n int) string { return string(rune(n)) }
	}
	step := 1
	if z < a {
		step = -1
	}
	var out []string
	for n := a; len(out) < maxBraces; n += step {
		out = append(out, show(n))
		if n == z {
			break
		}
	}
	return out
}

// printsEnvironment reports a ps that shows the environment of processes:
// an e among its options without a dash, or -E on macOS.
func printsEnvironment(rest []arg) bool {
	value := false
	for _, a := range rest {
		s := a.text
		if value {
			value = false
			continue
		}
		if strings.HasPrefix(s, "-") {
			value = len(s) == 2 && strings.ContainsAny(s[1:], "opuUtgGCO")
			if shortFlag(s, 'E') {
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

// quoted is the text of '...' or $'...'.
func quoted(q *syntax.SglQuoted) string {
	if q.Dollar {
		return ansiC(q.Value)
	}
	return q.Value
}

// ansiC decodes $'...'.
func ansiC(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		digits := func(base, most int) {
			end := i + 1
			for end < len(s) && end-i <= most && strings.IndexByte("0123456789abcdefABCDEF"[:map[int]int{8: 8, 16: 22}[base]], s[end]) >= 0 {
				end++
			}
			n, err := strconv.ParseUint(s[i+1:end], base, 32)
			if err != nil {
				b.WriteString(s[i-1 : i+1])
				return
			}
			if most > 3 {
				b.WriteRune(rune(n))
			} else {
				b.WriteByte(byte(n))
			}
			i = end - 1
		}
		switch s[i] {
		case 'n', 't', 'r', 'a', 'b', 'f', 'v':
			b.WriteByte("\n\t\r\a\b\f\v"[strings.IndexByte("ntrabfv", s[i])])
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'x':
			digits(16, 2)
		case 'u':
			digits(16, 4)
		case 'U':
			digits(16, 8)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			i--
			digits(8, 3)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
