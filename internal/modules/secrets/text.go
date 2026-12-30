package secrets

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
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
func takesCommand(name string, rest []shell.Arg) bool {
	return commandTakers[name] || slices.ContainsFunc(rest, func(a shell.Arg) bool {
		return a.Lit && shell.Shells[shell.CommandName(a.Text)]
	})
}

// freeText reports whether an argument is prose, such as a commit message,
// and not a path: it has a space in it and names no file that exists.
func (c Context) freeText(s string) bool {
	if !strings.ContainsAny(s, " \t\n") || mayExist(c.abs(s)) {
		return false
	}
	for _, dir := range c.line.Dirs() {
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
	return !strings.HasPrefix(s, ".") && !strings.ContainsAny(s, `/\~`+shell.Unknown) && !globMeta.MatchString(s)
}

// onlyWord reports whether s, refused by d, is a word that happens to read
// like a protected folder: the rule covers a folder's content, and there is
// no such folder in any directory the command may run in.
func (c Context) onlyWord(s string, d Decision) bool {
	if !strings.HasSuffix(d.Rule, "/**") || !bareWord(s) || slices.Contains(c.line.Dirs(), "") {
		return false
	}
	return !slices.ContainsFunc(c.places(s), mayExist)
}

// mayExist is true also for a file that permissions hide.
func mayExist(p string) bool {
	_, err := os.Lstat(p)
	return err == nil || errors.Is(err, fs.ErrPermission)
}
