package secrets

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// maxCopied is how many files of a copied folder are looked at.
const maxCopied = 20000

// rsyncValues are the rsync options that take the next argument, which is
// then no source.
var rsyncValues = map[string]bool{
	"--exclude": true, "--include": true, "--filter": true, "-f": true, "-e": true, "--rsh": true,
	"--exclude-from": true, "--include-from": true, "--files-from": true, "--backup-dir": true,
	"--suffix": true, "--chmod": true, "--chown": true, "--log-file": true, "-T": true,
	"--temp-dir": true, "--partial-dir": true, "--max-size": true, "--min-size": true,
	"--timeout": true, "--port": true, "--password-file": true, "--link-dest": true,
	"--compare-dest": true, "--copy-dest": true,
}

// copies denies a cp, mv, ln, rsync, install or ditto that would put a file
// in the place of a read-only one. It looks into the folders it copies, so
// one that brings nothing of the kind passes.
func (c Context) copies(name string, args []shell.Arg) Decision {
	var kept []shell.Arg
	for i := 0; i < len(args); i++ {
		if name == "rsync" && rsyncValues[args[i].Text] {
			i++
			continue
		}
		kept = append(kept, args[i])
	}
	sources, dst := copyOperands(kept)
	if dst == "" {
		return Decision{}
	}
	if name == "rsync" && slices.ContainsFunc(kept, func(a shell.Arg) bool { return strings.HasPrefix(a.Text, "--del") }) {
		// It removes from the destination what the source does not have.
		if d := c.writePath(dst, true); d.Deny {
			return d
		}
	}
	for _, to := range c.candidates(dst, name) {
		if d := c.writePath(to, false); d.Deny {
			return d
		}
		for _, source := range sources {
			for _, from := range c.candidates(source, name) {
				if d := c.lands(name, kept, from, to); d.Deny {
					return d
				}
			}
		}
	}
	return Decision{}
}

// lands judges copying from into or over to.
func (c Context) lands(name string, args []shell.Arg, from, to string) Decision {
	base := path.Base(filepath.ToSlash(from))
	// "x/." stands for what is in the folder; "x/" does for rsync, and for cp
	// on macOS but not on Linux.
	slash := strings.HasSuffix(from, "/")
	contents := base == "." || base == ".." || name == "ditto" || slash && name == "rsync"
	into := to + "/" + base
	info, found := c.stat(from)
	if name == "ln" || !found {
		if !contents {
			// The name itself is taken, whatever comes under it.
			if d := c.writePath(into, true); d.Deny {
				return d
			}
			if target, exists := c.stat(to); exists && target.IsDir() && (!slash || name != "cp") {
				return Decision{}
			}
		}
		return c.unclear(to)
	}
	if !info.IsDir() {
		return c.writePath(into, false)
	}
	if (name == "cp" || name == "install") && !recursive(args) {
		return Decision{}
	}
	targets := []string{to}
	if !contents {
		targets = []string{into}
		if _, exists := c.stat(to); !exists || slash && name == "cp" {
			targets = append(targets, to)
		}
	}
	files, all := c.under(from)
	for _, target := range targets {
		for _, f := range files {
			// A link takes the place of a whole folder.
			d := c.writePath(target+"/"+f.rel, f.link)
			if !d.Deny {
				continue
			}
			// A rule for a name holds in any folder, but a copy of the project
			// elsewhere replaces nothing.
			if _, exists := c.stat(target + "/" + f.rel); exists || rules.KindOf(d.Rule) != rules.Basename {
				return d
			}
		}
		if !all {
			if d := c.unclear(target); d.Deny {
				return d
			}
		}
	}
	return Decision{}
}

// unclear denies copying something that cannot be looked into over a folder
// with read-only files.
func (c Context) unclear(to string) Decision {
	d := c.writePath(to, true)
	if d.Deny {
		d.Reason = fmt.Sprintf("bulkhead: what this puts into %s cannot be told, and the folder holds files that must not change (%q): copy the files you need by name, or ask the person",
			c.show(to), d.Rule)
	}
	return d
}

type copied struct {
	rel  string
	link bool
}

// under lists the files in the folder p; all is false when there are too
// many or some cannot be seen.
func (c Context) under(p string) (files []copied, all bool) {
	all = true
	for _, root := range c.places(p) {
		root, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		err = filepath.WalkDir(root, func(f string, d fs.DirEntry, err error) error {
			all = all && err == nil
			if err != nil || d.IsDir() {
				return nil //nolint:nilerr // what cannot be read is noted in all
			}
			if len(files) >= maxCopied {
				return errTooManyFiles
			}
			rel, err := filepath.Rel(root, f)
			if err != nil {
				return err
			}
			files = append(files, copied{filepath.ToSlash(rel), d.Type()&fs.ModeSymlink != 0})
			return nil
		})
		if err != nil {
			all = false
		}
	}
	return files, all
}

var errTooManyFiles = errors.New("too many files")

// stat looks at p in every directory the line may be in.
func (c Context) stat(p string) (fs.FileInfo, bool) {
	for _, abs := range c.places(p) {
		if info, err := os.Stat(abs); err == nil {
			return info, true
		}
	}
	return nil, false
}

func recursive(args []shell.Arg) bool {
	return slices.ContainsFunc(args, func(a shell.Arg) bool {
		if strings.HasPrefix(a.Text, "--") {
			return a.Text == "--recursive" || a.Text == "--archive"
		}
		return strings.HasPrefix(a.Text, "-") && strings.ContainsAny(a.Text, "rRa")
	})
}

// copyOperands splits the operands of a cp-like command into the sources and
// the destination: the last one, or that of -t.
func copyOperands(args []shell.Arg) (sources []string, dst string) {
	for i, a := range args {
		switch {
		case (a.Text == "-t" || a.Text == "--target-directory") && i+1 < len(args):
			return operands(slices.Concat(args[:i], args[i+2:])), args[i+1].Text
		case strings.HasPrefix(a.Text, "--target-directory="):
			return operands(args), strings.TrimPrefix(a.Text, "--target-directory=")
		}
	}
	ops := operands(args)
	switch len(ops) {
	case 0:
		return nil, ""
	case 1:
		// ln FILE makes a link in the current directory.
		return ops, "."
	}
	return ops[:len(ops)-1], ops[len(ops)-1]
}

// downloads are the files curl or wget writes.
func downloads(name string, args []shell.Arg) []string {
	var files, urls []string
	dir, remote := "", name == "wget"
	outLong, dirLong, outShort, dirShort := "--output", "--output-dir", "o", ""
	if name == "wget" {
		outLong, dirLong, outShort, dirShort = "--output-document", "--directory-prefix", "O", "P"
	}
	for i := 0; i < len(args); i++ {
		text := args[i].Text
		next := func() string {
			if i++; i < len(args) {
				return args[i].Text
			}
			return ""
		}
		flag, value, joined := strings.Cut(text, "=")
		switch {
		case flag == outLong || flag == dirLong:
			if !joined {
				value = next()
			}
			if flag == outLong {
				files = append(files, value)
			} else {
				dir = value
			}
		case text == "--remote-name" || text == "--remote-name-all":
			remote = true
		case strings.HasPrefix(text, "--"):
		case strings.HasPrefix(text, "-") && len(text) > 1:
			// Short options go together, and a value may follow at once.
			for k, f := range text[1:] {
				if s := string(f); s == outShort || dirShort != "" && s == dirShort {
					value := text[k+2:]
					if value == "" {
						value = next()
					}
					if s == outShort {
						files = append(files, value)
					} else {
						dir = value
					}
					break
				}
				remote = remote || name == "curl" && f == 'O'
			}
		default:
			urls = append(urls, text)
		}
	}
	if remote && (name == "curl" || len(files) == 0) {
		for _, u := range urls {
			if parsed, err := url.Parse(u); err == nil && parsed.Path != "" {
				files = append(files, path.Base(parsed.Path))
			}
		}
	}
	if dir != "" {
		for i, f := range files {
			if !filepath.IsAbs(f) {
				files[i] = dir + "/" + f
			}
		}
	}
	return files
}

// movesHooks denies pointing git at other hooks than the guarded ones.
func movesHooks(args []shell.Arg) Decision {
	ops := operands(args)
	if len(ops) == 0 || ops[0] != "config" {
		return Decision{}
	}
	at := slices.IndexFunc(ops, func(s string) bool { return strings.EqualFold(s, "core.hooksPath") })
	unset := slices.ContainsFunc(args, func(a shell.Arg) bool { return strings.HasPrefix(a.Text, "--unset") }) || slices.Contains(ops, "unset")
	if at < 0 || at == len(ops)-1 && !unset {
		return Decision{}
	}
	return denyBy(".git/hooks/**", "core.hooksPath decides which git hooks run: ask the person to change it")
}
