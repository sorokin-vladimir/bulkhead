package secrets

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// commandTakers run a command or a program they get as one word, so a space
// in their argument does not make it free text.
var commandTakers = map[string]bool{
	"watch": true, "ssh": true, "su": true, "script": true, "parallel": true,
	"entr": true, "hyperfine": true, "tmux": true, "screen": true,
	"vi": true, "vim": true, "nvim": true, "ex": true, "ed": true,
	"sed": true, "gsed": true, "awk": true, "gawk": true, "sqlite3": true,
}

// takesCommand reports whether an argument may hold a command: the command is
// a command taker, or it starts a shell, as in docker exec app sh -c "...".
func takesCommand(name string, rest []arg) bool {
	return commandTakers[name] || slices.ContainsFunc(rest, func(a arg) bool {
		return a.lit && shells[commandName(a.text)]
	})
}

// freeText reports whether an argument is prose, such as a commit message,
// and not a path: it has a space in it and names no file that exists.
func (c Context) freeText(s string) bool {
	if !strings.ContainsAny(s, " \t\n") || mayExist(c.abs(s)) {
		return false
	}
	for _, dir := range c.dirs {
		if dir == "" {
			return false
		}
		moved := c
		moved.Cwd = dir
		if mayExist(moved.abs(s)) {
			return false
		}
	}
	return true
}

// cloudCLIs name their subcommands like folders, as in gcloud secrets list.
// Their first word is never a file.
var cloudCLIs = map[string]bool{
	"gcloud": true, "aws": true, "az": true, "doppler": true, "supabase": true,
	"fly": true, "flyctl": true, "heroku": true, "vault": true, "gh": true,
}

// bareWord reports whether s has nothing of a path in it but a name.
func bareWord(s string) bool {
	return !strings.HasPrefix(s, ".") && !strings.ContainsAny(s, `/\~`+unknown) && !globMeta.MatchString(s)
}

// onlyWord reports whether s, refused by d, is a word that happens to read
// like a protected folder: the rule covers a folder's content, and there is
// no such folder in any directory the command may run in.
func (c Context) onlyWord(s string, d Decision) bool {
	if !strings.HasSuffix(d.Rule, "/**") || !bareWord(s) || slices.Contains(c.dirs, "") {
		return false
	}
	return !slices.ContainsFunc(c.places(s), mayExist)
}

// mayExist is true also for a file that permissions hide.
func mayExist(p string) bool {
	_, err := os.Lstat(p)
	return err == nil || errors.Is(err, fs.ErrPermission)
}

// moved returns c.dirs extended by the target of x when x is a cd or pushd.
func (c Context) moved(x *syntax.CallExpr) []string {
	if len(x.Args) == 0 {
		return c.dirs
	}
	if name, ok := literal(x.Args[0]); !ok || (name != "cd" && name != "pushd") {
		return c.dirs
	}
	words := x.Args[1:]
	for len(words) > 0 {
		if option, ok := literal(words[0]); !ok || option != "--" && option != "-P" && option != "-L" {
			break
		}
		words = words[1:]
	}
	out := slices.Clone(c.dirs)
	targets := []string{"~"}
	switch len(words) {
	case 0:
	case 1:
		targets = c.expand(words[0])
	default:
		return append(out, "")
	}
	for _, target := range targets {
		dir := ""
		if target == "~" {
			out = append(out, c.Home)
		}
		// "-" and "~user" need the shell's state to resolve.
		known := strings.HasPrefix(target, "~/") || !strings.HasPrefix(target, "~") && !strings.HasPrefix(target, "-")
		if target != "" && known && !strings.Contains(target, unknown) {
			dir = c.from(target)
		}
		out = append(out, dir)
	}
	return out
}

// from resolves a cd target against the directory the line is in by now; it
// is empty when that directory is unknown.
func (c Context) from(target string) string {
	if len(c.dirs) == 0 || filepath.IsAbs(target) || strings.HasPrefix(target, "~/") {
		// Unlike other commands, cd folds ".." in the text of the path.
		return filepath.Clean(c.abs(target))
	}
	last := c.dirs[len(c.dirs)-1]
	if last == "" {
		return ""
	}
	return filepath.Join(last, target)
}
