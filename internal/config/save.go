package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const section = "[secret_guard]"

// SaveRulesUpdate sets rules_update in the global config and returns the
// file's path. It edits the text in place: other sections, comments and order
// stay as they are, which a TOML encoder would not keep.
func SaveRulesUpdate(home, mode string) (string, error) {
	path := GlobalPath(home)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	line := "rules_update = " + strconv.Quote(mode)
	out := withKey(string(data), line)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, []byte(out), perm)
}

// withKey puts line into the [secret_guard] section of text: in place of an
// earlier rules_update, else right under the header, else in a new section at
// the end.
func withKey(text, line string) string {
	lines := strings.SplitAfter(text, "\n")
	header := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == section {
			header = i
			break
		}
	}
	if header < 0 {
		if text == "" {
			return section + "\n" + line + "\n"
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		return text + "\n" + section + "\n" + line + "\n"
	}
	for i := header + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "[") {
			break
		}
		if key, _, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(key) == "rules_update" {
			lines[i] = line + "\n"
			return strings.Join(lines, "")
		}
	}
	if !strings.HasSuffix(lines[header], "\n") {
		lines[header] += "\n"
	}
	rest := append([]string{line + "\n"}, lines[header+1:]...)
	return strings.Join(append(lines[:header+1], rest...), "")
}
