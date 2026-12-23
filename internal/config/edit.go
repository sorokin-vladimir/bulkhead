package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// List keys of [secrets] that hold patterns.
const (
	KeyProtect  = "protect"
	KeyReadonly = "readonly"
	KeyAllow    = "allow"
)

// AddPattern adds pattern to the list key of [secrets] in the config file at
// path, creating the file when needed. added is false when the list holds it
// already. The rest of the file keeps its text.
func AddPattern(path, key, pattern string) (added bool, err error) {
	c, err := WithPattern(path, key, pattern)
	if err != nil || c.Before == c.After {
		return false, err
	}
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(c.After), perm)
}

// Change is the text of a config file before and after an edit that nobody
// has made yet. The texts are the same when there is nothing to edit.
type Change struct {
	Path          string
	Before, After string
}

// WithPattern is the edit that adds pattern to the list key of [secrets].
func WithPattern(path, key, pattern string) (Change, error) {
	c, err := unchanged(path)
	if err != nil {
		return c, err
	}
	_, err = c.edit(key, func(list []string) []string {
		if slices.Contains(list, pattern) {
			return list
		}
		return append(list, pattern)
	})
	return c, err
}

// WithoutPattern is the edit that takes pattern out of protect and readonly;
// keys are the lists that hold it.
func WithoutPattern(path, pattern string) (c Change, keys []string, err error) {
	if c, err = unchanged(path); err != nil {
		return c, nil, err
	}
	for _, key := range []string{KeyProtect, KeyReadonly} {
		changed, err := c.edit(key, func(list []string) []string {
			return slices.DeleteFunc(slices.Clone(list), func(p string) bool { return p == pattern })
		})
		if err != nil {
			return c, nil, err
		}
		if changed {
			keys = append(keys, key)
		}
	}
	return c, keys, nil
}

func unchanged(path string) (Change, error) {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Change{}, err
	}
	return Change{Path: path, Before: string(data), After: string(data)}, nil
}

func (c *Change) edit(key string, change func([]string) []string) (bool, error) {
	var f file
	if _, err := toml.Decode(c.After, &f); err != nil {
		return false, fmt.Errorf("read %s: %w", c.Path, err)
	}
	var list []string
	switch key {
	case KeyProtect:
		list = f.Secrets.Protect
	case KeyReadonly:
		list = f.Secrets.Readonly
	case KeyAllow:
		list = f.Secrets.Allow
	default:
		return false, fmt.Errorf("no list %q in [secrets]", key)
	}
	next := change(list)
	if slices.Equal(next, list) {
		return false, nil
	}
	out, err := setList(c.After, key, next)
	if err != nil {
		return false, fmt.Errorf("edit %s: %w", c.Path, err)
	}
	var check file
	if _, err := toml.Decode(out, &check); err != nil {
		return false, fmt.Errorf("edit %s: the result would not be valid TOML: %w", c.Path, err)
	}
	c.After = out
	return true, nil
}

const secretsHeader = "[secrets]"

// setList writes key = [values] into the [secrets] section of text: in place
// of the old array, else right under the header, else in a new section at the
// end. An empty list drops the key.
func setList(text, key string, values []string) (string, error) {
	line := key + " = " + renderList(values) + "\n"
	header := sectionStart(text)
	if header < 0 {
		if len(values) == 0 {
			return text, nil
		}
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		if text != "" {
			text += "\n"
		}
		return text + secretsHeader + "\n" + line, nil
	}
	bodyStart := header + lineEnd(text[header:])
	bodyEnd := len(text)
	for i := bodyStart; i < len(text); i += lineEnd(text[i:]) {
		if strings.HasPrefix(strings.TrimSpace(text[i:i+lineEnd(text[i:])]), "[") && !inArray(text[bodyStart:i]) {
			bodyEnd = i
			break
		}
	}
	for i := bodyStart; i < bodyEnd; i += lineEnd(text[i:]) {
		l := text[i : i+lineEnd(text[i:])]
		k, rest, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		start := i + strings.Index(l, "=") + 1 + (len(rest) - len(strings.TrimLeft(rest, " \t")))
		end, err := valueEnd(text, start)
		if err != nil {
			return "", err
		}
		end += lineEnd(text[end:])
		if len(values) == 0 {
			line = ""
		}
		return text[:i] + line + text[end:], nil
	}
	if len(values) == 0 {
		return text, nil
	}
	return text[:bodyStart] + line + text[bodyStart:], nil
}

// sectionStart is the offset of the [secrets] header line, or -1.
func sectionStart(text string) int {
	for i := 0; i < len(text); i += lineEnd(text[i:]) {
		if strings.TrimSpace(text[i:i+lineEnd(text[i:])]) == secretsHeader {
			return i
		}
	}
	return -1
}

// lineEnd is the length of the first line of s, its newline included.
func lineEnd(s string) int {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return i + 1
	}
	return len(s)
}

// inArray reports whether s ends inside an open array, so a line starting
// with "[" belongs to it and is no section header.
func inArray(s string) bool {
	depth, _ := scan(s)
	return depth > 0
}

// valueEnd is the offset just past the TOML value that starts at start.
func valueEnd(text string, start int) (int, error) {
	if start >= len(text) || text[start] != '[' {
		return 0, errors.New("the list is not an array")
	}
	depth := 0
	for i := start; i < len(text); i++ {
		d, n := scanOne(text, i)
		depth += d
		if n > 1 {
			i += n - 1
			continue
		}
		if depth == 0 {
			return i + 1, nil
		}
	}
	return 0, errors.New("the array has no end")
}

// scan returns the bracket depth after s and its length.
func scan(s string) (int, int) {
	depth := 0
	for i := 0; i < len(s); i++ {
		d, n := scanOne(s, i)
		depth += d
		i += n - 1
	}
	return depth, len(s)
}

// scanOne looks at s[i]: it returns the change in bracket depth and how many
// bytes it took, skipping whole strings and comments.
func scanOne(s string, i int) (int, int) {
	switch s[i] {
	case '[':
		return 1, 1
	case ']':
		return -1, 1
	case '#':
		return 0, lineEnd(s[i:])
	case '"', '\'':
		q := s[i]
		for j := i + 1; j < len(s); j++ {
			if q == '"' && s[j] == '\\' {
				j++
				continue
			}
			if s[j] == q {
				return 0, j - i + 1
			}
		}
		return 0, len(s) - i
	}
	return 0, 1
}

func renderList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
