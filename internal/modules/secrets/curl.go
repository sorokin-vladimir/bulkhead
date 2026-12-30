package secrets

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// curl sends a header or a password without showing it, so a secret manager
// may stand in a substitution there: the agent gets the reply, not the
// secret. The same holds for no other place and no other command.

// curlSends are the options whose value curl sends and never prints, each
// with what the value must have before the secret. Without it curl may take
// the secret for a file name or a user name and quote it in a message.
var curlSends = map[string]func(lead string) bool{
	"-H": isText, "--header": isText,
	"-d": isText, "--data": isText, "--data-raw": isText, "--data-binary": isText, "--json": isText,
	"-u": hasUser, "--user": hasUser,
	"--oauth2-bearer": func(string) bool { return true },
}

func isText(lead string) bool { return lead != "" && lead[0] != '@' }

func hasUser(lead string) bool { return strings.Contains(lead, ":") }

// curlShows are the options that print or save what curl sends, or may bring
// such an option from a file.
var curlShows = []string{"--verbose", "--trace", "--trace-ascii", "--libcurl", "--config"}

// curlValued are the short options that take a value: the rest of their word
// or the next one.
const curlValued = "AbcCdDeEFhHKmoPQrtTuUwxXyYz"

// sentByCurl lists the substitutions of a call that hold a secret manager
// whose output only curl sees.
func (c Context) sentByCurl(x *syntax.CallExpr) []*syntax.CmdSubst {
	var out []*syntax.CmdSubst
	for _, part := range c.unseen(x) {
		if s, ok := part.(*syntax.CmdSubst); ok && c.onlyManager(s) {
			out = append(out, s)
		}
	}
	return out
}

// unseen lists the substitutions and variables of a call to curl whose value
// it sends without showing it.
func (c Context) unseen(x *syntax.CallExpr) []syntax.WordPart {
	if c.notes.traced || len(x.Args) == 0 {
		return nil
	}
	if name, ok := shell.Literal(x.Args[0]); !ok || shell.CommandName(name) != "curl" {
		return nil
	}
	var out []syntax.WordPart
	for i, w := range x.Args[1:] {
		option, _ := shell.Literal(x.Args[i])
		if accepts, ok := curlSends[lastOption(option)]; ok {
			out = append(out, insertions(w, accepts)...)
		}
	}
	if len(out) == 0 || c.curlMayShow(x) {
		return nil
	}
	return out
}

// lastOption is the option of curl that takes the next word: -H for -sH.
func lastOption(word string) string {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return word
	}
	if i := strings.IndexAny(word[1:], curlValued); i != len(word)-2 {
		return ""
	}
	return "-" + word[len(word)-1:]
}

// curlMayShow reports whether an option prints what curl sends, or one that
// cannot be told from the text might.
func (c Context) curlMayShow(x *syntax.CallExpr) bool {
	for _, w := range x.Args[1:] {
		if _, bare := w.Parts[0].(*syntax.ParamExp); bare && len(w.Parts) == 1 {
			if slices.ContainsFunc(c.line.Expand(w), func(v string) bool { return strings.Contains(v, shell.Unknown) }) {
				return true
			}
		}
	}
	for _, args := range c.line.Readings(x.Args) {
		for _, a := range args[1:] {
			if long, ok := strings.CutPrefix(a.Text, "--"); ok && long != "" {
				// curl takes a long option by its first letters too.
				if strings.HasPrefix(long, "trace") || slices.ContainsFunc(curlShows, func(o string) bool { return strings.HasPrefix(o, a.Text) }) {
					return true
				}
				continue
			}
			if strings.HasPrefix(a.Text, "-") {
				group := a.Text[1:]
				if i := strings.IndexAny(group, curlValued); i >= 0 {
					group = group[:i+1]
				}
				if strings.ContainsAny(group, "vK") {
					return true
				}
			}
		}
	}
	return false
}

// insertions lists the substitutions and variables of a word that accepts the
// known text before them. Outside double quotes they do not count: there the
// shell splits a value into several arguments.
func insertions(w *syntax.Word, accepts func(lead string) bool) []syntax.WordPart {
	var out []syntax.WordPart
	lead := ""
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			lead += p.Value
		case *syntax.SglQuoted:
			lead += p.Value
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				switch q := inner.(type) {
				case *syntax.Lit:
					lead += q.Value
				case *syntax.CmdSubst, *syntax.ParamExp:
					if accepts(lead) {
						out = append(out, q)
					}
				}
			}
		}
	}
	return out
}

// onlyManager reports whether a substitution runs a secret manager and
// nothing else. Its messages may be thrown away.
func (c Context) onlyManager(s *syntax.CmdSubst) bool {
	if len(s.Stmts) != 1 {
		return false
	}
	stmt := s.Stmts[0]
	for _, r := range stmt.Redirs {
		file, _ := shell.Literal(r.Word)
		if r.N == nil || r.N.Value != "2" || r.Op != syntax.RdrOut || file != "/dev/null" {
			return false
		}
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) == 0 {
		return false
	}
	nested := false
	for _, w := range call.Args {
		syntax.Walk(w, func(n syntax.Node) bool {
			switch n.(type) {
			case *syntax.CmdSubst, *syntax.ProcSubst:
				nested = true
			}
			return !nested
		})
	}
	return !nested && !slices.ContainsFunc(c.line.Readings(call.Args), func(args []shell.Arg) bool {
		return !secretManager(shell.CommandOf(args), args[1:]).Deny
	})
}

// notesTrace remembers that the shell prints each command with its
// substitutions done: then curl's silence does not help.
func (c Context) notesTrace(name string, rest []shell.Arg) {
	if c.notes == nil || name != "set" && !shell.Shells[name] {
		return
	}
	for _, a := range rest {
		if shell.ShortFlag(a.Text, 'x') || a.Text == "xtrace" {
			c.notes.traced = true
		}
	}
}
