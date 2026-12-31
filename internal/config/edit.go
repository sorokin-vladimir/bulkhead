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

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// List keys of [secrets] that hold patterns.
const (
	KeyProtect  = "protect"
	KeyReadonly = "readonly"
	KeyAllow    = "allow"
)

// List keys of [commands] that hold rules, next to KeyAllow.
const (
	KeyDeny = "deny"
	KeyAsk  = "ask"
)

const (
	sectionSecrets  = "secrets"
	sectionCommands = "commands"
)

// AddPattern adds pattern to the list key of [secrets] in the config file at
// path, creating the file when needed. added is false when the list holds it
// already. The rest of the file keeps its text.
func AddPattern(path, key, pattern string) (added bool, err error) {
	c, err := WithPattern(path, key, pattern)
	if err != nil || c.Before == c.After {
		return false, err
	}
	return true, c.Write()
}

// Change is the text of a config file before and after an edit that nobody
// has made yet. The texts are the same when there is nothing to edit.
type Change struct {
	Path          string
	Before, After string
}

// Write makes the edit, creating the file when needed.
func (c Change) Write() error {
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(c.Path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(c.Path, []byte(c.After), perm)
}

// WithPattern is the edit that adds pattern to the list key of [secrets].
func WithPattern(path, key, pattern string) (Change, error) {
	c, err := unchanged(path)
	if err != nil {
		return c, err
	}
	return c, c.add(sectionSecrets, key, pattern)
}

// WithoutPattern is the edit that takes pattern out of protect and readonly;
// keys are the lists that hold it.
func WithoutPattern(path, pattern string) (c Change, keys []string, err error) {
	if c, err = unchanged(path); err != nil {
		return c, nil, err
	}
	for _, key := range []string{KeyProtect, KeyReadonly} {
		changed, err := c.drop(sectionSecrets, key, func(p string) bool { return p == pattern })
		if err != nil {
			return c, nil, err
		}
		if changed {
			keys = append(keys, key)
		}
	}
	return c, keys, nil
}

// WithCommand is the edit that adds rule to the list key of [commands]. An
// equal rule under ask gives way to one under deny. moved tells that there
// was one.
func WithCommand(path, key string, rule shell.Pattern) (c Change, moved bool, err error) {
	if c, err = unchanged(path); err != nil {
		return c, false, err
	}
	if key == KeyDeny {
		if moved, err = c.dropCommand(KeyAsk, rule); err != nil {
			return c, false, err
		}
	}
	return c, moved, c.add(sectionCommands, key, rule.String())
}

// WithoutCommand is the edit that takes the rules equal to rule out of deny
// and ask; keys are the lists that hold one.
func WithoutCommand(path string, rule shell.Pattern) (c Change, keys []string, err error) {
	if c, err = unchanged(path); err != nil {
		return c, nil, err
	}
	for _, key := range []string{KeyDeny, KeyAsk} {
		changed, err := c.dropCommand(key, rule)
		if err != nil {
			return c, nil, err
		}
		if changed {
			keys = append(keys, key)
		}
	}
	return c, keys, nil
}

func (c *Change) dropCommand(key string, rule shell.Pattern) (bool, error) {
	return c.drop(sectionCommands, key, func(text string) bool {
		p, err := shell.ParsePattern(text)
		return err == nil && p.Same(rule)
	})
}

func unchanged(path string) (Change, error) {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Change{}, err
	}
	return Change{Path: path, Before: string(data), After: string(data)}, nil
}

// add puts value at the end of a list, unless the list holds it already.
func (c *Change) add(section, key, value string) error {
	list, err := listOf(c.After, section, key)
	if err != nil {
		return fmt.Errorf("read %s: %w", c.Path, err)
	}
	if slices.Contains(list, value) {
		return nil
	}
	out, err := withValue(c.After, section, key, value)
	if err != nil {
		return fmt.Errorf("edit %s: %w", c.Path, err)
	}
	return c.set(out, section, key, append(slices.Clone(list), value))
}

// drop takes the values that gone tells out of a list, and the key with them
// when none is left.
func (c *Change) drop(section, key string, gone func(string) bool) (bool, error) {
	list, err := listOf(c.After, section, key)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", c.Path, err)
	}
	left := slices.DeleteFunc(slices.Clone(list), gone)
	if len(left) == len(list) {
		return false, nil
	}
	out, err := withoutValues(c.After, section, key, func(i int) bool { return len(left) == 0 || gone(list[i]) })
	if err != nil {
		return false, fmt.Errorf("edit %s: %w", c.Path, err)
	}
	return true, c.set(out, section, key, left)
}

// set takes text as the new content once it reads as meant: the edits work on
// the text, and a file may be written in a way they do not know.
func (c *Change) set(text, section, key string, want []string) error {
	got, err := listOf(text, section, key)
	if err != nil {
		return fmt.Errorf("edit %s: the result would not be valid TOML: %w", c.Path, err)
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("edit %s: cannot change %s under [%s]; edit it by hand", c.Path, key, section)
	}
	c.After = text
	return nil
}

func listOf(text, section, key string) ([]string, error) {
	var f file
	if _, err := toml.Decode(text, &f); err != nil {
		return nil, err
	}
	lists := map[string][]string{
		sectionSecrets + "." + KeyProtect:  f.Secrets.Protect,
		sectionSecrets + "." + KeyReadonly: f.Secrets.Readonly,
		sectionSecrets + "." + KeyAllow:    f.Secrets.Allow,
		sectionCommands + "." + KeyDeny:    f.Commands.Deny,
		sectionCommands + "." + KeyAsk:     f.Commands.Ask,
		sectionCommands + "." + KeyAllow:   f.Commands.Allow,
	}
	list, ok := lists[section+"."+key]
	if !ok {
		return nil, fmt.Errorf("no list %q in [%s]", key, section)
	}
	return list, nil
}

// withValue puts value at the end of the array of key, in the way the array
// is written; without the key, right under the header of the section; without
// the section, in a new one at the end.
func withValue(text, section, key, value string) (string, error) {
	line := key + " = [" + quoted(value) + "]\n"
	bodyStart, bodyEnd, ok := findSection(text, section)
	if !ok {
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		if text != "" {
			text += "\n"
		}
		return text + "[" + section + "]\n" + line, nil
	}
	_, open, ok := findKey(text, bodyStart, bodyEnd, key)
	if !ok {
		if !strings.HasSuffix(text[:bodyStart], "\n") {
			line = "\n" + line
		}
		return text[:bodyStart] + line + text[bodyStart:], nil
	}
	items, end, err := readArray(text, open)
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		if !strings.Contains(text[open:end], "\n") {
			return text[:open+1] + quoted(value) + text[open+1:], nil
		}
		at := open + lineEnd(text[open:])
		return text[:at] + "  " + quoted(value) + "," + lineBreak(text[:at]) + text[at:], nil
	}
	last := items[len(items)-1]
	point := max(last.end, last.comma)
	if !strings.Contains(text[point:end], "\n") {
		return text[:last.end] + ", " + quoted(value) + text[last.end:], nil
	}
	// The array has a line per value, or a few: the new one gets its own.
	start := lineStart(text, last.start)
	indent := "  "
	if start > open {
		indent = text[start : start+len(text[start:])-len(strings.TrimLeft(text[start:], " \t"))]
	}
	at := point + lineEnd(text[point:])
	added := indent + quoted(value)
	if last.comma >= 0 {
		return text[:at] + added + "," + lineBreak(text[:at]) + text[at:], nil
	}
	return text[:last.end] + "," + text[last.end:at] + added + lineBreak(text[:at]) + text[at:], nil
}

// withoutValues takes the values with the numbers that gone tells out of the
// array of key. When none is left, the whole key goes.
func withoutValues(text, section, key string, gone func(i int) bool) (string, error) {
	bodyStart, bodyEnd, _ := findSection(text, section)
	line, open, ok := findKey(text, bodyStart, bodyEnd, key)
	if !ok {
		return "", fmt.Errorf("no line for %s under [%s]", key, section)
	}
	items, end, err := readArray(text, open)
	if err != nil {
		return "", err
	}
	// From the last one on, so that the numbers of those before it stay true.
	for i := len(items) - 1; i >= 0; i-- {
		if !gone(i) {
			continue
		}
		from, to := itemCut(text, items, i, open, end)
		text = text[:from] + text[to:]
		if items, end, err = readArray(text, open); err != nil {
			return "", err
		}
	}
	if len(items) == 0 {
		return text[:line] + text[end+1+lineEnd(text[end+1:]):], nil
	}
	return text, nil
}

// itemCut is the part of text to take out with a value: its line when it has
// one of its own, else the value and one comma.
func itemCut(text string, items []item, i, open, end int) (from, to int) {
	it := items[i]
	sameLine := func(a, b int) bool { return !strings.Contains(text[a:b], "\n") }
	if i > 0 && sameLine(items[i-1].end, it.start) {
		return items[i-1].end, it.end
	}
	if i+1 < len(items) && sameLine(it.end, items[i+1].start) {
		return it.start, items[i+1].start
	}
	start, past := lineStart(text, it.start), max(it.end, it.comma)
	next := past + lineEnd(text[past:])
	rest := strings.TrimSpace(text[past:next])
	if start > open && next <= end && (rest == "" || rest[0] == '#') {
		return start, next
	}
	return it.start, past
}

// findSection is the part of text under the header of a section, up to the
// next header.
func findSection(text, section string) (start, end int, ok bool) {
	for i := 0; i < len(text); i += lineEnd(text[i:]) {
		line, _, _ := strings.Cut(text[i:i+lineEnd(text[i:])], "#")
		if strings.TrimSpace(line) != "["+section+"]" {
			continue
		}
		start = i + lineEnd(text[i:])
		for j := start; j < len(text); j += lineEnd(text[j:]) {
			if strings.HasPrefix(strings.TrimSpace(text[j:j+lineEnd(text[j:])]), "[") && !inArray(text[start:j]) {
				return start, j, true
			}
		}
		return start, len(text), true
	}
	return 0, 0, false
}

// findKey is where the line of key starts between from and to, and where its
// value does.
func findKey(text string, from, to int, key string) (line, value int, ok bool) {
	for i := from; i < to; i += lineEnd(text[i:]) {
		l := text[i : i+lineEnd(text[i:])]
		k, rest, ok := strings.Cut(l, "=")
		if ok && strings.TrimSpace(k) == key {
			return i, i + len(k) + 1 + len(rest) - len(strings.TrimLeft(rest, " \t")), true
		}
	}
	return 0, 0, false
}

// lineEnd is the length of the first line of s, its newline included.
func lineEnd(s string) int {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return i + 1
	}
	return len(s)
}

// lineStart is where the line around the offset i starts.
func lineStart(s string, i int) int { return strings.LastIndexByte(s[:i], '\n') + 1 }

// lineBreak is the one s ends with.
func lineBreak(s string) string {
	if strings.HasSuffix(s, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

// inArray reports whether s ends inside an open array, so a line starting
// with "[" belongs to it and is no section header.
func inArray(s string) bool {
	depth := 0
	for i := 0; i < len(s); {
		d, n := scanOne(s, i)
		depth += d
		i += n
	}
	return depth > 0
}

// item is a string of an array: where it starts and ends, and the offset past
// the comma after it, or -1.
type item struct{ start, end, comma int }

// readArray finds the strings of the array that starts at open, and its
// closing bracket.
func readArray(text string, open int) (items []item, end int, err error) {
	if open >= len(text) || text[open] != '[' {
		return nil, 0, errors.New("the list is not an array")
	}
	for i := open + 1; i < len(text); {
		_, n := scanOne(text, i)
		switch text[i] {
		case ']':
			return items, i, nil
		case '"', '\'':
			items = append(items, item{i, i + n, -1})
		case ',':
			if len(items) > 0 {
				items[len(items)-1].comma = i + 1
			}
		}
		i += n
	}
	return nil, 0, errors.New("the array has no end")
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

// quoted is s as a TOML string.
func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
