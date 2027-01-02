package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/sorokin-vladimir/cippus/internal/files"
)

// Up to 0.6.3 cippus was called bulkhead, and its configs had that name. They
// have the same form. An old file counts for as long as there is no new one:
// a project nobody has moved yet must not lose its rules without a word.

// bulkheadUserPath is the user config of bulkhead.
func bulkheadUserPath(home string) string {
	return filepath.Join(home, ".config", "bulkhead", "config.toml")
}

// bulkheadProjectPath is the project config of bulkhead.
func bulkheadProjectPath(root string) string {
	return filepath.Join(root, ".bulkhead.toml")
}

// inUse is the file that counts: old only while current is not there.
func inUse(current, old string) string {
	if !exists(current) && exists(old) {
		return old
	}
	return current
}

// Old is a config of bulkhead that is still there.
type Old struct {
	Path string
	// Read tells that it still counts, as there is no new one.
	Read bool
}

// OldUser is bulkhead's user config; ok is false when there is none.
func OldUser(home string) (o Old, ok bool) {
	return oldFile(userPath(home), bulkheadUserPath(home))
}

// OldProject is bulkhead's project config; ok is false when there is none.
func OldProject(root string) (o Old, ok bool) {
	return oldFile(projectPath(root), bulkheadProjectPath(root))
}

func oldFile(current, old string) (Old, bool) {
	return Old{Path: old, Read: !exists(current)}, exists(old)
}

// takeOverUser copies bulkhead's user config, once. The old file stays:
// bulkhead reads it in the projects that have not moved yet.
func takeOverUser(home string) ([]string, error) {
	o, ok := OldUser(home)
	if !ok || !o.Read {
		return nil, nil
	}
	to := userPath(home)
	if err := copyNew(o.Path, to); err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("copied your settings from %s to %s; keep the old file while any project still runs bulkhead",
		files.Tilde(home, o.Path), files.Tilde(home, to))}, nil
}

// takeOverProject does the same for a project.
func takeOverProject(root string) ([]string, error) {
	o, ok := OldProject(root)
	if !ok || !o.Read {
		return nil, nil
	}
	to := projectPath(root)
	if err := copyNew(o.Path, to); err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("copied the project's settings from %s to %s; commit it, and remove the old file, which cippus no longer reads",
		filepath.Base(o.Path), filepath.Base(to))}, nil
}

func copyNew(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return files.Write(to, data)
}
