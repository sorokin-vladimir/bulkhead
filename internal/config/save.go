package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// SaveRulesUpdate sets rules_update in the user config and returns the
// file's path. It edits the text in place: sections, comments and order stay
// as they are, which a TOML encoder would not keep.
func SaveRulesUpdate(home, mode string) (string, error) {
	path := UserPath(home)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	out := withTopKey(string(data), "rules_update", "rules_update = "+strconv.Quote(mode))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, []byte(out), perm)
}

// withTopKey puts line at the top level of text, before any section: in
// place of an earlier line for key, else at the start.
func withTopKey(text, key, line string) string {
	lines := strings.SplitAfter(text, "\n")
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "[") {
			break
		}
		if k, _, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(k) == key {
			end := ""
			if strings.HasSuffix(l, "\n") {
				end = "\n"
			}
			lines[i] = line + end
			return strings.Join(lines, "")
		}
	}
	if text == "" {
		return line + "\n"
	}
	sep := "\n"
	if strings.HasPrefix(strings.TrimSpace(text), "[") {
		sep = "\n\n"
	}
	return line + sep + text
}
