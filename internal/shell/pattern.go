package shell

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Pattern is a command as a rule names it: the program, the first words after
// it, and options that may stand anywhere. What else the command has does not
// matter.
type Pattern struct {
	text  string
	name  string
	words []string
	flags []string
}

func (p Pattern) String() string { return p.text }

// Name is the program the pattern is about.
func (p Pattern) Name() string { return p.name }

// ParsePattern reads a pattern such as "git push --force".
func ParsePattern(text string) (Pattern, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return Pattern{}, errors.New(`write the words of a command, such as "git push"`)
	}
	args, ok := plainCommand(text)
	if !ok || strings.HasPrefix(args[0], "-") || slices.Contains(args, "--") {
		return Pattern{}, errors.New(`write one plain command, such as "git push"`)
	}
	if i := slices.IndexFunc(args, globMeta); i >= 0 {
		if i > 0 && i == len(args)-1 && args[i] == "*" {
			return Pattern{}, fmt.Errorf("write %q, it covers any arguments", strings.Join(args[:i], " "))
		}
		return Pattern{}, errors.New("globs have no meaning here: write the words of the command")
	}
	p := Pattern{text: text, name: CommandName(args[0])}
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && a != "-" {
			p.flags = append(p.flags, a)
		} else {
			p.words = append(p.words, a)
		}
	}
	return p, nil
}

func globMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// plainCommand splits text that is one command and nothing else.
func plainCommand(text string) ([]string, bool) {
	file, err := syntax.NewParser().Parse(strings.NewReader(text), "")
	if err != nil || len(file.Stmts) != 1 {
		return nil, false
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) == 0 || len(stmt.Redirs) > 0 || stmt.Negated || stmt.Background || stmt.Coprocess {
		return nil, false
	}
	var out []string
	for _, w := range call.Args {
		s, ok := Literal(w)
		if !ok || s == "" {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// Match is how a command fits a pattern.
type Match int

// Matches.
const (
	Differs Match = iota
	// Unclear is a command of the same program whose words cannot be told
	// from the text, as in git "$cmd".
	Unclear
	Fits
)

// Match compares the pattern with a command.
func (p Pattern) Match(c Call) Match {
	if c.Name != p.name {
		return Differs
	}
	for _, f := range p.flags {
		if !hasFlag(c.Args, f) {
			return Differs
		}
	}
	return pick(p.name, c.Args, p.words)
}

// Covers tells whether every command that fits q fits p too.
func (p Pattern) Covers(q Pattern) bool {
	if p.name != q.name || len(p.words) > len(q.words) || !slices.Equal(p.words, q.words[:len(p.words)]) {
		return false
	}
	args := make([]Arg, len(q.flags))
	for i, f := range q.flags {
		args[i] = Arg{Text: f, Lit: true}
	}
	return !slices.ContainsFunc(p.flags, func(f string) bool { return !hasFlag(args, f) })
}

// Same tells whether the same commands fit p and q, however they are written.
func (p Pattern) Same(q Pattern) bool { return p.Covers(q) && q.Covers(p) }

// Overlaps tells whether some command fits both p and q.
func (p Pattern) Overlaps(q Pattern) bool {
	n := min(len(p.words), len(q.words))
	return p.name == q.name && slices.Equal(p.words[:n], q.words[:n])
}

// HasLongFlag tells whether p names an option such as --force, which does not
// stand for its short form.
func (p Pattern) HasLongFlag() bool {
	return slices.ContainsFunc(p.flags, func(f string) bool { return strings.HasPrefix(f, "--") })
}

// hasFlag looks for an option among args. Short ones may stand in any group:
// -rf is in -r -f and in -vfr.
func hasFlag(args []Arg, flag string) bool {
	letters := ""
	if !strings.HasPrefix(flag, "--") {
		letters = flag[1:]
	}
	for _, a := range args {
		text := a.Text + a.Partial
		if text == "--" {
			break
		}
		if text == flag || strings.HasPrefix(text, flag+"=") {
			return true
		}
		if letters != "" && len(text) > 1 && text[0] == '-' && text[1] != '-' {
			group, _, _ := strings.Cut(text[1:], "=")
			letters = strings.Map(func(r rune) rune {
				if strings.ContainsRune(group, r) {
					return -1
				}
				return r
			}, letters)
			if letters == "" {
				return true
			}
		}
	}
	return false
}

// valued are the options in front of a subcommand that take the next word,
// for programs where all of them are known. Of other programs' options any
// may take one.
var valued = map[string][]string{
	"git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source", "--super-prefix"},
}

// What the word after an option is.
type following int

const (
	ownWord following = iota
	maybeValue
	surelyValue
)

func after(name, option string) following {
	options, known := valued[name]
	switch {
	case option == "--" || strings.Contains(option, "="):
		return ownWord
	case !known:
		return maybeValue
	case slices.Contains(options, option):
		return surelyValue
	}
	return ownWord
}

// Subcommand is the place among the arguments of the first that is neither an
// option nor the value of one, or -1 when there is none or the text does not
// tell it. It is exact only for a program whose options are known, as git's.
func (c Call) Subcommand() int {
	next := ownWord
	for i, a := range c.Args {
		text := a.Text + a.Partial
		switch {
		case next == surelyValue:
			next = ownWord
		case len(text) > 1 && text[0] == '-':
			next = after(c.Name, text)
		case !a.Lit || text == "":
			return -1
		default:
			return i
		}
	}
	return -1
}

// pick tells whether args pick the subcommand made of words. A word that may
// be the value of an option before it is tried both ways.
func pick(name string, args []Arg, words []string) Match {
	if len(words) == 0 {
		return Fits
	}
	next, best, passed := ownWord, Differs, false
	for i, a := range args {
		text := a.Text + a.Partial
		switch {
		case text == "" && a.Expanded:
			// The shell drops it.
			continue
		case next == surelyValue:
			next = ownWord
		case len(text) > 1 && text[0] == '-':
			next = after(name, text)
		case !a.Lit:
			if next == ownWord {
				return Unclear
			}
			next, passed = ownWord, true
		case text == words[0]:
			// Below a subcommand the options are others.
			m := pick("", args[i+1:], words[1:])
			if m == Fits || next == ownWord {
				return max(m, best)
			}
			next, best = ownWord, max(m, best)
		case next == ownWord:
			return best
		default:
			next = ownWord
		}
	}
	if passed {
		return Unclear
	}
	return best
}
