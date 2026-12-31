// Package files holds what every part of bulkhead that writes a file or shows
// its path to the person does the same way.
package files

import (
	"io/fs"
	"os"
	"path/filepath"
)

// Write replaces the file at path, keeping its permissions, or creates it with
// its folder.
func Write(path string, data []byte) error {
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

// Tilde is the absolute path p with slashes, and with ~/ for the home folder.
// Both messages and the patterns of the user config write paths so.
func Tilde(home, p string) string {
	if rel, err := filepath.Rel(home, p); err == nil && filepath.IsLocal(rel) {
		return "~/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(p)
}
