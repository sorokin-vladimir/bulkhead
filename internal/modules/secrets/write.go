package secrets

import (
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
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
	removers = map[string]bool{"rm": true, "rmdir": true, "unlink": true, "shred": true, "mv": true}
	// These change only their destination: the last operand, or -t DIR.
	copiers = map[string]bool{"cp": true, "install": true, "ln": true, "rsync": true, "ditto": true}
	// These change their file operands only with -i.
	inPlaceEditors = map[string]bool{"sed": true, "gsed": true, "perl": true, "ruby": true}
)

// writes denies a command that would change a read-only file.
func (c Context) writes(name string, rest []arg) Decision {
	var targets []string
	tree := false
	switch {
	case removers[name]:
		targets, tree = operands(rest), true
	case changesOperands[name]:
		targets = operands(rest)
	case copiers[name]:
		targets = copyTargets(rest)
	case inPlaceEditors[name] && inPlace(rest):
		targets = operands(rest)
	case name == "dd":
		for _, a := range rest {
			if a.lit && strings.HasPrefix(a.text, "of=") {
				targets = append(targets, strings.TrimPrefix(a.text, "of="))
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
	return Decision{}
}

// operands are the literal arguments that are not options; after "--" all are.
func operands(args []arg) []string {
	var out []string
	opts := true
	for _, a := range args {
		if !a.lit {
			continue
		}
		if opts && a.text == "--" {
			opts = false
			continue
		}
		if opts && strings.HasPrefix(a.text, "-") {
			continue
		}
		out = append(out, a.text)
	}
	return out
}

// copyTargets are the paths a cp-like command writes: the destination, and
// the destination joined with each source's name for when it is a directory.
func copyTargets(args []arg) []string {
	var dir string
	for i, a := range args {
		switch {
		case (a.text == "-t" || a.text == "--target-directory") && i+1 < len(args):
			dir = args[i+1].text
		case strings.HasPrefix(a.text, "--target-directory="):
			dir = strings.TrimPrefix(a.text, "--target-directory=")
		}
	}
	ops := operands(args)
	sources := ops
	if dir == "" {
		if len(ops) == 0 {
			return nil
		}
		dir, sources = ops[len(ops)-1], ops[:len(ops)-1]
	} else if len(ops) > 0 && ops[0] == dir {
		sources = ops[1:]
	}
	out := []string{dir}
	for _, s := range sources {
		out = append(out, filepath.Join(dir, filepath.Base(s)))
	}
	return out
}

// inPlace reports a -i, -pi, -i.bak or --in-place option.
func inPlace(args []arg) bool {
	for _, a := range args {
		if !a.lit {
			continue
		}
		if strings.HasPrefix(a.text, "--in-place") {
			return true
		}
		// perl -Mstrict and -Ilib take a value that may contain an i.
		short := strings.HasPrefix(a.text, "-") && !strings.HasPrefix(a.text, "--") &&
			!strings.HasPrefix(a.text, "-M") && !strings.HasPrefix(a.text, "-I")
		if short && strings.Contains(a.text, "i") {
			return true
		}
	}
	return false
}
