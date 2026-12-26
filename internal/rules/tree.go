package rules

import (
	"io/fs"
	"path/filepath"
)

// File is one file of a walked folder. It carries the names it goes by, so
// that no rule has to ask the disk for its links again: this runs for every
// file of the project on every tool call.
type File struct {
	// Rel is the path from the walked folder, slash-separated.
	Rel string
	// Abs is the path as the folder was given.
	Abs   string
	names []name
}

// Walk lists the files under root as Files does, ready to be matched.
func (s *Set) Walk(root string) (files []File, unreadable []string, err error) {
	roots := variants(root)
	unreadable, err = walk(root, func(rel string, d fs.DirEntry) {
		f := File{Rel: filepath.ToSlash(rel), Abs: filepath.Join(root, rel)}
		if d.Type().IsRegular() {
			// The walk enters no linked folder, so only root itself may have
			// another name.
			f.names = make([]name, len(roots))
			for i, r := range roots {
				f.names[i] = s.name(filepath.Join(r, rel))
			}
		} else {
			f.names = s.names(variants(f.Abs))
		}
		files = append(files, f)
	})
	return files, unreadable, err
}

// MatchFile is Match for a walked file.
func (s *Set) MatchFile(f File) (Rule, bool) { return s.matchNames(f.names) }

// AllowedFile is Allowed for a walked file.
func (s *Set) AllowedFile(f File) bool {
	_, ok := s.allowedNames(f.names)
	return ok
}

// Covered lists which of the walked files rule alone covers.
func (s *Set) Covered(rule Rule, files []File) []File {
	p := newPattern(rule.Pattern, s.homes)
	var out []File
	for _, f := range files {
		if p.covers(f.names) {
			out = append(out, f)
		}
	}
	return out
}
