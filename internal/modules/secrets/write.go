package secrets

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// writeRedirects are the redirections that open their target for writing.
var writeRedirects = map[syntax.RedirOperator]bool{
	syntax.RdrOut: true, syntax.AppOut: true, syntax.RdrInOut: true,
	syntax.RdrClob: true, syntax.DplOut: true,
	syntax.RdrAll: true, syntax.RdrAllClob: true, syntax.AppAll: true, syntax.AppAllClob: true,
}

var (
	// Every operand of these is changed. With removers a directory takes
	// every file inside it along.
	changesOperands = map[string]bool{
		"tee": true, "truncate": true, "touch": true, "sponge": true,
		"chmod": true, "chown": true, "chgrp": true, "chflags": true, "xattr": true,
	}
	// These leave the content of an existing file as it is, so they may
	// touch a protected one: chmod 600 .env even helps.
	keepsContent = map[string]bool{
		"touch": true, "chmod": true, "chown": true, "chgrp": true, "chflags": true, "xattr": true,
	}
	removers = map[string]bool{"rm": true, "rmdir": true, "unlink": true, "shred": true}
	// These change only their destination: the last operand, or -t DIR.
	copiers = map[string]bool{"cp": true, "install": true, "ln": true, "rsync": true, "ditto": true}
	// These change their file operands only with -i.
	inPlaceEditors = map[string]bool{"sed": true, "gsed": true, "perl": true, "ruby": true}
)

// writes denies a command that would change a read-only or a protected file.
func (c Context) writes(name string, rest []shell.Arg) Decision {
	var targets []string
	tree := false
	switch {
	case removers[name]:
		targets, tree = operands(rest), true
	case changesOperands[name]:
		targets = operands(rest)
	case name == "mv":
		// The sources go away, folders with all they hold.
		targets, _ = copyOperands(rest)
		tree = true
		if d := c.copies(name, rest); d.Deny {
			return d
		}
		_, dst := copyOperands(rest)
		if d := c.changes(name, rest, []string{dst}); d.Deny {
			return d
		}
	case copiers[name]:
		if d := c.copies(name, rest); d.Deny {
			return d
		}
		_, dst := copyOperands(rest)
		return c.changes(name, rest, []string{dst})
	case name == "curl" || name == "wget":
		targets = downloads(name, rest)
	case name == "patch" || name == "git" && appliesDiff(rest):
		// The file to patch, or files that hold a diff.
		for _, a := range rest {
			for _, file := range []string{a.Text, strings.TrimPrefix(a.Text, "-i"), strings.TrimPrefix(a.Text, "--input=")} {
				for _, text := range c.diffIn(file) {
					if d := c.diff(text, rest); d.Deny {
						return d
					}
				}
			}
		}
		if name == "patch" {
			targets = operands(rest)
		}
	case name == "git":
		return movesHooks(rest)
	case name == "go":
		targets = c.goBuilds(rest)
	case name == "brew":
		return unlinks(rest)
	case inPlaceEditors[name] && inPlace(rest):
		targets = operands(rest)
	case name == "dd":
		for _, a := range rest {
			if a.Lit && strings.HasPrefix(a.Text, "of=") {
				targets = append(targets, strings.TrimPrefix(a.Text, "of="))
			}
		}
	}
	for _, t := range targets {
		for _, cand := range c.candidates(t, name) {
			if d := c.writePath(cand, tree); d.Deny {
				return d
			}
		}
	}
	if keepsContent[name] {
		return Decision{}
	}
	return c.changes(name, rest, targets)
}

// changes denies changing a protected file among targets. Prose and a word
// that only reads like a protected folder pass, as they do for a read.
func (c Context) changes(name string, rest []shell.Arg, targets []string) Decision {
	strict := takesCommand(name, rest)
	for _, t := range targets {
		for _, cand := range c.candidates(t, name) {
			if !strict && c.freeText(cand) {
				continue
			}
			if d := c.changePath(cand); d.Deny && !c.onlyWord(cand, d) {
				return d
			}
		}
	}
	return Decision{}
}

// operands are the literal arguments that are not options; after "--" all are.
func operands(args []shell.Arg) []string {
	var out []string
	opts := true
	for _, a := range args {
		if !a.Lit {
			continue
		}
		if opts && a.Text == "--" {
			opts = false
			continue
		}
		if opts && strings.HasPrefix(a.Text, "-") {
			continue
		}
		out = append(out, a.Text)
	}
	return out
}

// inPlace reports a -i, -pi, -i.bak or --in-place option.
func inPlace(args []shell.Arg) bool {
	for _, a := range args {
		if !a.Lit {
			continue
		}
		if strings.HasPrefix(a.Text, "--in-place") {
			return true
		}
		// perl -Mstrict and -Ilib take a value that may contain an i.
		short := strings.HasPrefix(a.Text, "-") && !strings.HasPrefix(a.Text, "--") &&
			!strings.HasPrefix(a.Text, "-M") && !strings.HasPrefix(a.Text, "-I")
		if short && strings.Contains(a.Text, "i") {
			return true
		}
	}
	return false
}
