package secrets

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// gitNameOptions are the git commands that print names at most, each with the
// options that keep it so. An option missing here leaves the command judged
// as a read: status -v shows a diff, ls-files -s a hash of the content, and
// --pathspec-from-file may quote the file in an error.
var gitNameOptions = map[string]*regexp.Regexp{
	"check-ignore": regexp.MustCompile(`^(-[vnq]+|--verbose|--non-matching|--quiet|--no-index)$`),
	"ls-files":     regexp.MustCompile(`^(-[cdmotiz]+|--cached|--deleted|--modified|--others|--ignored|--exclude-standard|--error-unmatch)$`),
	"status":       regexp.MustCompile(`^(-[sbz]+|-u(no|normal|all)?|--short|--branch|--long|--porcelain(=v1)?|--ignored|--untracked-files(=(no|normal|all))?)$`),
	"rm":           regexp.MustCompile(`^(-[rfqn]+|--cached|--force|--quiet|--dry-run|--ignore-unmatch)$`),
}

// showsNames reports whether a git command shows or changes only what git
// knows of the names it is given. rm counts with --cached: it takes the file
// out of the index and leaves it on the disk.
func showsNames(rest []shell.Arg) bool {
	if slices.ContainsFunc(rest, func(a shell.Arg) bool { return !a.Lit }) {
		return false
	}
	// Of the options before the command only the directory is known to be
	// harmless: -c may name a program to run.
	for len(rest) > 1 && rest[0].Text == "-C" {
		rest = rest[2:]
	}
	if len(rest) == 0 {
		return false
	}
	command, args := rest[0].Text, rest[1:]
	options, ok := gitNameOptions[command]
	if !ok {
		return false
	}
	cached := false
	for _, a := range args {
		if a.Text == "--" {
			break
		}
		if strings.HasPrefix(a.Text, "-") && !options.MatchString(a.Text) {
			return false
		}
		cached = cached || a.Text == "--cached"
	}
	return command != "rm" || cached
}
