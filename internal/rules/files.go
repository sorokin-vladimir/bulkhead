package rules

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// skipDirs are not walked when the project's files are listed.
var skipDirs = map[string]bool{".git": true, "node_modules": true}

// maxOutside is how many files and folders one rule may look at outside the
// project: this runs on every tool call, and a home folder is large.
const maxOutside = 2000

// OutsideFiles lists the existing files outside the project that protect
// rules for the home folder and absolute paths cover, and SSH keys, which
// rules cover by name. unlisted holds the patterns that reach over too many
// files to list; their files stay protected all the same.
func (s *Set) OutsideFiles() (files, unlisted []string) {
	seen := map[string]bool{}
	add := func(p string) {
		if seen[p] || within(p, s.Root()) {
			return
		}
		seen[p] = true
		if _, ok := s.Match(p); ok {
			files = append(files, p)
		}
	}
	home := s.homes[0]
	for _, rule := range s.protect {
		var pattern string
		switch KindOf(rule.Pattern) {
		case Home:
			pattern = filepath.ToSlash(home) + rule.Pattern[1:]
		case Absolute:
			pattern = strings.ReplaceAll(rule.Pattern, `\`, "/")
		default:
			continue
		}
		found, ok := expand(pattern)
		if !ok {
			unlisted = append(unlisted, rule.Pattern)
		}
		for _, p := range found {
			add(p)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(home, ".ssh"))
	for _, e := range entries {
		if !e.IsDir() {
			add(filepath.Join(home, ".ssh", e.Name()))
		}
	}
	return files, unlisted
}

// expand lists the files an absolute pattern covers. ok is false when it
// gave up at maxOutside.
func expand(pattern string) (files []string, ok bool) {
	base, glob := doublestar.SplitPattern(pattern)
	if !strings.ContainsAny(glob, "*?[{") {
		if _, err := os.Stat(filepath.FromSlash(pattern)); err != nil {
			return nil, true
		}
		return []string{filepath.FromSlash(pattern)}, true
	}
	whole := newGlob(pattern)
	deep := strings.Contains(glob, "**")
	depth := strings.Count(glob, "/")
	base = filepath.FromSlash(base)
	looked := 0
	// WalkDir does not enter a folder that is a link, as dotfiles often are.
	real, err := filepath.EvalSymlinks(base)
	if err != nil {
		return nil, true
	}
	err = filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// A folder that cannot be read hides only itself.
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if looked++; looked > maxOutside {
			return errTooMany
		}
		rel, err := filepath.Rel(real, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != real && (skipDirs[d.Name()] || !deep && strings.Count(filepath.ToSlash(rel), "/") >= depth) {
				return filepath.SkipDir
			}
			return nil
		}
		if named := filepath.Join(base, rel); whole.match(Fold(filepath.ToSlash(named))) {
			files = append(files, named)
		}
		return nil
	})
	return files, err == nil
}

var errTooMany = errors.New("too many files")

// Files lists the files under root, slash-separated and relative, without
// .git and node_modules. A folder that cannot be read hides only itself: it
// goes to unreadable, and one that vanished meanwhile is left out.
func Files(root string) (out, unreadable []string, err error) {
	unreadable, err = walk(root, func(rel string, _ fs.DirEntry) { out = append(out, filepath.ToSlash(rel)) })
	return out, unreadable, err
}

// walk calls file for every file that Files lists, with its path from root.
func walk(root string, file func(rel string, d fs.DirEntry)) (unreadable []string, err error) {
	// WalkDir takes a folder that is a link for a file, and a project may be
	// opened through one.
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			if rel, relErr := filepath.Rel(root, p); relErr == nil && !errors.Is(err, fs.ErrNotExist) {
				unreadable = append(unreadable, filepath.ToSlash(rel))
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		file(rel, d)
		return nil
	})
	return unreadable, err
}
