package secrets

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// ignoreList matches files that list names to leave out: .gitignore,
// .dockerignore and the like, and git's own list for one clone.
var ignoreList = regexp.MustCompile(`(^|/)(\.[a-z]+ignore|\.git/info/exclude)$`)

func isIgnoreList(p string) bool { return ignoreList.MatchString(filepath.ToSlash(p)) }

// plainGrep is an option of grep that takes no value, so the word after it is
// the pattern. -f is not among them: it reads the patterns from a file.
var plainGrep = regexp.MustCompile(`^-[EFGPciqnvwxsHh]+$`)

func prints(name string) bool { return name == "echo" || name == "printf" || name == "print" }

// listsNames reports whether x only writes words into an ignore list, as in
// echo .env >> .gitignore: they are names there, and nothing opens them. Into
// any other file they stay paths, since xargs may read them from it.
func (c Context) listsNames(x *syntax.Stmt) bool {
	call, ok := x.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(x.Redirs) == 0 {
		return false
	}
	if name, lit := shell.Literal(call.Args[0]); !lit || !prints(name) {
		return false
	}
	return !slices.ContainsFunc(x.Redirs, func(r *syntax.Redirect) bool {
		if r.Op != syntax.RdrOut && r.Op != syntax.AppOut || r.N != nil && r.N.Value != "1" {
			return true
		}
		return slices.ContainsFunc(c.line.Expand(r.Word), func(to string) bool { return !isIgnoreList(to) })
	})
}

// patternAt is the place of the pattern in a grep that looks through ignore
// lists alone, as in grep -qxF .env .gitignore, or -1. Any option that might
// take a value leaves the question open.
func patternAt(name string, rest []shell.Arg) int {
	if name != "grep" && name != "egrep" && name != "fgrep" {
		return -1
	}
	i := 0
	for i < len(rest) && rest[i].Lit && plainGrep.MatchString(rest[i].Text) {
		i++
	}
	if i+1 >= len(rest) || strings.HasPrefix(rest[i].Text+rest[i].Partial, "-") {
		return -1
	}
	if slices.ContainsFunc(rest[i+1:], func(a shell.Arg) bool { return !a.Lit || !isIgnoreList(a.Text) }) {
		return -1
	}
	return i
}
