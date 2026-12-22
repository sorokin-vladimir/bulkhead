package claude

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// personalFiles are the files that hold the person's own rules and what
// install wrote there, with the exclude line for each; the first is the one
// Claude Code itself excludes.
var personalFiles = []struct{ rel, exclude string }{
	{LocalRel, "**/" + LocalRel},
	{LocalLedgerRel, "**/" + LocalLedgerRel},
}

// keepLocalOut makes sure git leaves the personal files of the project at
// root out of commits, before personal rules go into them. It adds each to
// the repository's own excludes when nothing ignores it yet, and refuses when
// git already tracks one. note tells the person what happened; ok says
// whether the files may hold personal rules. Outside a git repository there
// is nothing to do.
func keepLocalOut(root string) (note string, ok bool) {
	if _, err := gitIn(root, "rev-parse", "--git-dir"); err != nil {
		return "", true
	}
	var added []string
	for _, f := range personalFiles {
		if _, err := gitIn(root, "ls-files", "--error-unmatch", f.rel); err == nil {
			return "git tracks " + f.rel + ", so your own rules stay out of it and only the hook holds them; untrack it with git rm --cached " + f.rel, false
		}
		if _, err := gitIn(root, "check-ignore", "-q", f.rel); err == nil {
			continue
		}
		path, err := gitIn(root, "rev-parse", "--git-path", "info/exclude")
		if err != nil {
			return "could not find the repository's excludes file: " + err.Error(), false
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		if err := appendLine(path, f.exclude); err != nil {
			return "could not add " + f.rel + " to " + filepath.ToSlash(path) + ": " + err.Error(), false
		}
		added = append(added, f.rel)
		note = "added " + strings.Join(added, " and ") + " to " + filepath.ToSlash(path) + ", so git leaves them out"
	}
	return note, true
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
