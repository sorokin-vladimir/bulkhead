// Package keys reads secrets files. Parse lists key names and whether each has
// a value, for showing to an agent; Values returns the values themselves, for
// masking them in tool output, and must never feed anything shown. Errors
// never quote the file's content.
package keys

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Key is one key name and whether it holds a non-empty value.
type Key struct {
	Name string
	Set  bool
}

// Kind says what the name of a value is.
type Kind string

// Kinds of names a file gives.
const (
	// KeyName is the key the value is stored under.
	KeyName Kind = "KEY"
	// Host is the host the password is for, in formats without keys.
	Host Kind = "HOST"
	// File means the value has no name of its own, only the file it is in.
	File Kind = "FILE"
)

// Value is one value of a secrets file. Name is empty for the File kind.
type Value struct {
	Kind Kind
	Name string
	Text string
	// Guess is true when the text only looks like a secret.
	Guess bool
}

// Content is what Read took from a file.
type Content struct {
	Format Format
	Values []Value
	// Guessed is true when the format is not known or the file does not
	// follow it.
	Guessed bool
	Binary  bool
}

// Format is a secrets file format.
type Format int

// Supported formats.
const (
	// Unknown is a file whose name tells nothing. It is read as dotenv only
	// when all of it is.
	Unknown Format = iota
	Dotenv
	JSON
	TOML
	INI
	YAML
	Netrc
	Pgpass
	GitCredentials
	Npmrc
)

func (f Format) String() string {
	return [...]string{"unknown", "dotenv", "json", "toml", "ini", "yaml", "netrc", "pgpass", "git-credentials", "npmrc"}[f]
}

// ErrNoNames is the error for a file without key names to show.
var ErrNoNames = errors.New("no key names in this file, or its format is not known")

var errSyntax = errors.New("not valid")

// entry is one key with its values: one for most formats, several for an
// array.
type entry struct {
	name   string
	values []string
	// kind is KeyName when empty.
	kind Kind
	// label replaces name in a Value.
	label string
	// plain marks a value the format shows to be no secret, such as the
	// registry address in .npmrc.
	plain bool
}

func (e entry) set() bool {
	return slices.ContainsFunc(e.values, func(v string) bool { return v != "" })
}

// FormatOf picks the format from the file name.
func FormatOf(name string) Format {
	name = filepath.ToSlash(name)
	base := path.Base(name)
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return Dotenv
	}
	switch base {
	case ".netrc", "_netrc":
		return Netrc
	case ".pgpass", "pgpass.conf":
		return Pgpass
	case ".git-credentials":
		return GitCredentials
	case ".npmrc":
		return Npmrc
	case ".pypirc":
		return INI
	case "credentials":
		if path.Base(path.Dir(name)) == ".aws" {
			return INI
		}
	case "config":
		if path.Base(path.Dir(name)) == ".kube" {
			return YAML
		}
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".json":
		return JSON
	case ".toml":
		return TOML
	case ".ini", ".cfg", ".conf":
		return INI
	case ".yml", ".yaml":
		return YAML
	}
	return Unknown
}

// Parse lists the keys of data, read in the format FormatOf(name) picks. A
// name that comes up again, as in an array of tables, is listed once.
func Parse(name string, data []byte) ([]Key, error) {
	entries, err := parse(name, data)
	if err != nil {
		return nil, err
	}
	out := make([]Key, 0, len(entries))
	at := map[string]int{}
	for _, e := range entries {
		if i, ok := at[e.name]; ok {
			out[i].Set = out[i].Set || e.set()
			continue
		}
		at[e.name] = len(out)
		out = append(out, Key{e.name, e.set()})
	}
	return out, nil
}

// Read takes the non-empty values of data. When the format is not known or
// the file does not follow it, pieces of the text that look like a secret
// are added to what could be read. Only for masking.
func Read(name string, data []byte) Content {
	c := Content{Format: FormatOf(name)}
	if bytes.IndexByte(data, 0) >= 0 {
		c.Binary = true
		return c
	}
	entries, err := parse(name, data)
	if c.Format == Unknown && err == nil {
		c.Format = Dotenv
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.plain {
			continue
		}
		kind, label := e.kind, e.label
		if kind == "" {
			kind = KeyName
		}
		if label == "" {
			label = e.name
		}
		for _, v := range e.values {
			if v != "" {
				c.Values = append(c.Values, Value{Kind: kind, Name: label, Text: v})
				seen[v] = true
			}
		}
	}
	if err == nil {
		return c
	}
	c.Guessed = true
	for _, v := range guess(normal(data)) {
		if !seen[v] {
			seen[v] = true
			c.Values = append(c.Values, Value{Kind: File, Text: v, Guess: true})
		}
	}
	return c
}

// parse returns what could be read also next to an error.
func parse(name string, data []byte) ([]entry, error) {
	entries, err := parseFormat(name, data)
	if isToolConfig(name) {
		for i, e := range entries {
			entries[i].plain = !secretField(e.name)
		}
	}
	return entries, err
}

func parseFormat(name string, data []byte) ([]entry, error) {
	text := normal(data)
	switch FormatOf(name) {
	case Dotenv:
		entries, _ := parseDotenv(text)
		return entries, nil
	case JSON:
		return parseJSON(data)
	case TOML:
		return parseTOML(text)
	case INI:
		return parseINI(text), nil
	case YAML:
		return parseYAML(data)
	case Netrc:
		return parseNetrc(text)
	case Pgpass:
		return parsePgpass(text)
	case GitCredentials:
		return parseGitCredentials(text)
	case Npmrc:
		return parseNpmrc(text), nil
	default:
		entries, whole := parseDotenv(text)
		// A lone word with base64 padding reads as a key without a value.
		if !whole || len(entries) == 0 || len(entries) == 1 && !entries[0].set() {
			return entries, ErrNoNames
		}
		return entries, nil
	}
}

func normal(data []byte) string {
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// Render prints one key per line, names aligned, "set" or "empty" beside each.
func Render(keys []Key) string {
	width := 0
	for _, k := range keys {
		width = max(width, len(k.Name))
	}
	var b strings.Builder
	for _, k := range keys {
		state := "empty"
		if k.Set {
			state = "set"
		}
		fmt.Fprintf(&b, "%-*s  %s\n", width, k.Name, state)
	}
	return b.String()
}

var (
	dotenvLine  = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$`)
	onlyPadding = regexp.MustCompile(`^=+$`)
)

// parseDotenv reads the KEY=value lines of text. whole is false when it holds
// anything else but blank lines and comments.
func parseDotenv(text string) (out []entry, whole bool) {
	whole = true
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		m := dotenvLine.FindStringSubmatch(lines[i])
		if m == nil {
			if l := strings.TrimSpace(lines[i]); l != "" && !strings.HasPrefix(l, "#") {
				whole = false
			}
			continue
		}
		value := strings.TrimSpace(m[2])
		if onlyPadding.MatchString(value) {
			whole = false
		}
		// A double-quoted value may span lines: collect up to its closing quote.
		if strings.HasPrefix(value, `"`) && closingQuote(value[1:]) < 0 {
			parts := []string{value[1:]}
			for i++; i < len(lines); i++ {
				if end := closingQuote(lines[i]); end >= 0 {
					parts = append(parts, lines[i][:end])
					break
				}
				parts = append(parts, lines[i])
			}
			out = append(out, entry{name: m[1], values: []string{strings.Join(parts, "\n")}})
			continue
		}
		out = append(out, entry{name: m[1], values: []string{unquote(value)}})
	}
	return out, whole
}

func closingQuote(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func unquote(v string) string {
	if i := strings.Index(v, " #"); i >= 0 && !strings.HasPrefix(v, `"`) && !strings.HasPrefix(v, "'") {
		v = strings.TrimSpace(v[:i])
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

func parseINI(text string) []entry {
	var out []entry
	section := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if section != "" {
			name = section + "." + name
		}
		out = append(out, entry{name: name, values: []string{unquote(strings.TrimSpace(line[i+1:]))}})
	}
	return out
}
