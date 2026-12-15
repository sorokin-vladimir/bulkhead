package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// localRel is the Claude Code settings file that stays with the person.
const localRel = ".claude/settings.local.json"

// excludeLine is the pattern Claude Code itself uses for the local file.
const excludeLine = "**/.claude/settings.local.json"

// keepLocalOut makes sure git leaves the local settings file of the project at
// root out of commits, before personal rules go into it. It adds the file to
// the repository's own excludes when nothing ignores it yet, and refuses when
// git already tracks it. note tells the person what happened; ok says whether
// the file may hold personal rules. Outside a git repository there is nothing
// to do.
func keepLocalOut(root string) (note string, ok bool) {
	if _, err := gitIn(root, "rev-parse", "--git-dir"); err != nil {
		return "", true
	}
	if _, err := gitIn(root, "ls-files", "--error-unmatch", localRel); err == nil {
		return "git tracks " + localRel + ", so your own rules stay out of it and only the hook holds them; untrack it with git rm --cached " + localRel, false
	}
	if _, err := gitIn(root, "check-ignore", "-q", localRel); err == nil {
		return "", true
	}
	path, err := gitIn(root, "rev-parse", "--git-path", "info/exclude")
	if err != nil {
		return "could not find the repository's excludes file: " + err.Error(), false
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	shown := filepath.ToSlash(path)
	if err := appendLine(path, excludeLine); err != nil {
		return "could not add " + localRel + " to " + shown + ": " + err.Error(), false
	}
	return "added " + localRel + " to " + shown + ", so git leaves it out", true
}

func gitIn(root string, args ...string) (string, error) {
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output()
	return strings.TrimSpace(string(out)), err
}

func appendLine(path, line string) error {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	text := string(data)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(text+line+"\n"), 0o644)
}
