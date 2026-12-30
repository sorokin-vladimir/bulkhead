package secrets

import (
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// maxDiff is how much of a file is searched for the names in a diff.
const maxDiff = 4 << 20

// diffTarget is a line of a diff that names a file it changes.
var diffTarget = regexp.MustCompile(`(?m)^(?:\+\+\+|---|\*\*\*|Index:|rename to|copy to|diff --git \S+) +"?([^\t\r\n"]+)`)

// appliesDiff reports a git command that changes files by a diff.
func appliesDiff(args []shell.Arg) bool {
	ops := operands(args)
	return len(ops) > 0 && (ops[0] == "apply" || ops[0] == "am")
}

// diff denies a patch that changes a read-only file. How many leading
// folders are taken off its names depends on options, so each way counts.
// args are those of the command, which may name the folder to work in.
func (c Context) diff(text string, args []shell.Arg) Decision {
	dirs := []string{""}
	for i, a := range args {
		if (a.Text == "-d" || a.Text == "--directory") && i+1 < len(args) {
			dirs = append(dirs, args[i+1].Text+"/")
		} else if dir, ok := strings.CutPrefix(a.Text, "--directory="); ok {
			dirs = append(dirs, dir+"/")
		} else if dir, ok := strings.CutPrefix(a.Text, "-d"); ok && dir != "" {
			dirs = append(dirs, dir+"/")
		}
	}
	for _, m := range diffTarget.FindAllStringSubmatch(text, -1) {
		for name := strings.TrimSpace(m[1]); name != ""; {
			for _, dir := range dirs {
				if d := c.writePath(dir+name, false); d.Deny {
					return d
				}
			}
			_, rest, ok := strings.Cut(name, "/")
			if !ok {
				break
			}
			name = strings.TrimLeft(rest, "/")
		}
	}
	return Decision{}
}

// diffIn is the text of a file, when it is there and is one with lines a
// diff has.
func (c Context) diffIn(file string) []string {
	if file == "" || strings.HasPrefix(file, "-") {
		return nil
	}
	info, ok := c.stat(file)
	if !ok || !info.Mode().IsRegular() {
		return nil
	}
	for _, p := range c.places(file) {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, maxDiff))
		_ = f.Close()
		if err == nil && diffTarget.Match(data) {
			return []string{string(data)}
		}
	}
	return nil
}
