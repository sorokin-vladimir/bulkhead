package shell

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Arg is one argument of a command in one of its readings.
type Arg struct {
	Text string
	// Lit is true when the whole text is told; else Text is empty and
	// Partial holds it with its unknown parts.
	Lit     bool
	Partial string
	// Expanded is true when variables took part.
	Expanded bool
}

// ShortFlag reports whether s is a group of short options with f in it.
func ShortFlag(s string, f byte) bool {
	return len(s) > 1 && s[0] == '-' && s[1] != '-' && strings.IndexByte(s[1:], f) >= 0
}

// CommandOf is the name of the command args start. When only the folder of
// it is unknown, as in "$(brew --prefix)/bin/x", the name still counts; an
// unknown name is empty.
func CommandOf(args []Arg) string {
	if args[0].Lit {
		return CommandName(args[0].Text)
	}
	if name := CommandName(args[0].Partial); !strings.Contains(name, Unknown) {
		return name
	}
	return ""
}

// Literal returns the text of a word that has no expansions in it.
func Literal(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescape(p.Value, ""))
		case *syntax.SglQuoted:
			b.WriteString(quoted(p))
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(unescape(lit.Value, "\"\\$`\n"))
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// CommandName is the bare name of a command word: its last path element,
// with either separator, and without a Windows .exe suffix.
func CommandName(word string) string {
	base := path.Base(strings.ReplaceAll(word, `\`, "/"))
	// Where files ignore the letter case, CAT runs cat.
	return rules.Fold(strings.TrimSuffix(strings.TrimSuffix(base, ".exe"), ".EXE"))
}

// unescape removes the backslashes bash removes: before any character outside
// quotes (escapable empty), and only before the given characters inside
// double quotes.
func unescape(s, escapable string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (escapable == "" || strings.IndexByte(escapable, s[i+1]) >= 0) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// params lists the variables a word expands.
func params(w *syntax.Word) []string {
	var out []string
	syntax.Walk(w, func(n syntax.Node) bool {
		if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil {
			out = append(out, p.Param.Value)
		}
		return true
	})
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
	from, _ := Literal(b.Elems[0])
	to, _ := Literal(b.Elems[1])
	show := strconv.Itoa
	a, errA := strconv.Atoi(from)
	z, errZ := strconv.Atoi(to)
	if errA != nil || errZ != nil {
		if len(from) != 1 || len(to) != 1 {
			return []string{Unknown}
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
