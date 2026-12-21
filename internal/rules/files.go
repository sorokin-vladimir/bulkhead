package rules

import (
	"io/fs"
	"path/filepath"
)

// skipDirs are not walked when the project's files are listed.
var skipDirs = map[string]bool{".git": true, "node_modules": true}

// Files lists the files under root, slash-separated and relative, without
// .git and node_modules.
func Files(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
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
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}
