package commands

import (
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// An alias hides the command a rule names: gp may be git push, and so may
// git please. Each is put in place of its name, and the result is judged.

// WithAliases returns the module that follows the aliases of the agent's
// shell; find gives the text of one.
func (m *Module) WithAliases(find func(name string) (string, bool)) *Module {
	out := *m
	out.shellAlias = find
	return &out
}

// maxAliases is how many aliases inside one another are followed.
const maxAliases = 8

// aliases judges what c runs when its name, or its git subcommand, is an
// alias.
func (j judge) aliases(l shell.Line, c shell.Call) bool {
	if len(j.seen) >= maxAliases {
		return false
	}
	if find := j.m.shellAlias; find != nil && !slices.Contains(j.seen, c.Word) {
		if text, ok := find(c.Word); ok {
			seen, args := []string{c.Word}, c.Args
			// After a blank at the end the next word may be an alias too.
			for strings.HasSuffix(text, " ") && len(args) > 0 {
				next, ok := find(args[0].Text)
				if !ok || slices.Contains(seen, args[0].Text) {
					break
				}
				seen, text, args = append(seen, args[0].Text), text+next, args[1:]
			}
			if j.follow(l, text, args, seen...) {
				return true
			}
		}
	}
	if c.Name != "git" {
		return false
	}
	at := c.Subcommand()
	if at < 0 || gitCommands[c.Args[at].Text] || slices.Contains(j.seen, "git "+c.Args[at].Text) {
		return false
	}
	name := c.Args[at].Text
	text, ok := inlineAlias(c.Args[:at], name)
	if !ok {
		text, ok = j.m.gitAlias(folders(l, c.Args[:at]), l.Environ, name)
	}
	if !ok {
		return false
	}
	if command, isShell := strings.CutPrefix(text, "!"); isShell {
		text = command
	} else {
		text = "git " + text
	}
	return j.follow(l, text, c.Args[at+1:], "git "+name)
}

// follow judges the text of an alias with the arguments it was given.
func (j judge) follow(l shell.Line, text string, args []shell.Arg, names ...string) bool {
	var b strings.Builder
	b.WriteString(text)
	for _, a := range args {
		b.WriteString(" " + a.Quoted())
	}
	j.seen = slices.Concat(j.seen, names)
	return shell.Walk(b.String(), l, j)
}

// inlineAlias is an alias set on the command line itself: git -c alias.x=push x.
func inlineAlias(options []shell.Arg, name string) (text string, ok bool) {
	for i := 0; i+1 < len(options); i++ {
		if options[i].Text != "-c" {
			continue
		}
		key, value, _ := strings.Cut(options[i+1].Text, "=")
		if strings.EqualFold(key, "alias."+name) {
			text, ok = value, true
		}
	}
	return text, ok
}

// folders are where git may run, the likeliest first: the folder the line has
// got to, with every -C on top. Aliases for all folders are found in the last.
func folders(l shell.Line, options []shell.Arg) []string {
	dir := l.Cwd
	if dirs := l.Dirs(); len(dirs) > 0 && dirs[len(dirs)-1] != "" {
		dir = dirs[len(dirs)-1]
	}
	for i := 0; i+1 < len(options); i++ {
		if options[i].Text != "-C" || !options[i+1].Lit {
			continue
		}
		if to := options[i+1].Text; filepath.IsAbs(to) || strings.HasPrefix(to, "~/") {
			dir = l.Abs(to)
		} else {
			dir = filepath.Join(dir, to)
		}
	}
	return []string{dir, l.Cwd}
}

// gitTimeout is far more than git needs to read its config.
const gitTimeout = 2 * time.Second

var aliasName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

// askGit reads an alias as git finds it from the first of dirs that is there.
func askGit(dirs, env []string, name string) (string, bool) {
	if !aliasName.MatchString(name) {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	for _, dir := range dirs {
		cmd := exec.CommandContext(ctx, "git", "config", "--get", "alias."+name)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.Output()
		if err == nil {
			return strings.TrimRight(string(out), "\r\n"), true
		}
		if cmd.ProcessState != nil {
			return "", false // git ran, and knows no such alias
		}
	}
	return "", false
}

// gitCommands are git's own, which no alias can replace. One missing here
// only costs a question to git.
var gitCommands = func() map[string]bool {
	out := map[string]bool{}
	for name := range strings.FieldsSeq(`
add am annotate apply archive backfill bisect blame branch bugreport bundle cat-file check-attr check-ignore check-mailmap
check-ref-format checkout checkout-index cherry cherry-pick clean clone column commit commit-graph commit-tree config
count-objects credential credential-cache credential-store daemon describe diagnose diff diff-files diff-index diff-pairs
diff-tree difftool fast-export fast-import fetch fetch-pack filter-branch fmt-merge-msg for-each-ref for-each-repo
format-patch fsck gc get-tar-commit-id grep hash-object help history hook index-pack init init-db interpret-trailers lfs
last-modified log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base merge-file merge-index
merge-tree mergetool mktag mktree multi-pack-index mv name-rev notes pack-objects pack-refs patch-id prune prune-packed
pull push range-diff read-tree rebase receive-pack reflog refs remote repack replace replay repo rerere reset restore
rev-list rev-parse revert rm send-pack shortlog show show-branch show-index show-ref sparse-checkout stage stash status
stripspace submodule subtree switch symbolic-ref tag unpack-file unpack-objects update-index update-ref
update-server-info upload-archive upload-pack var verify-commit verify-pack verify-tag version whatchanged worktree
write-tree`) {
		out[name] = true
	}
	return out
}()
