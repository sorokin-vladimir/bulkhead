package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v4"
)

func parseJSON(data []byte) ([]entry, error) {
	// UseNumber keeps a number as the file spells it: output shows it so.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("JSON is %w", errSyntax)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("JSON is %w", errSyntax)
	}
	return flatten(v)
}

func parseTOML(text string) ([]entry, error) {
	var v map[string]any
	if _, err := toml.Decode(text, &v); err != nil {
		return nil, fmt.Errorf("TOML is %w", errSyntax)
	}
	return flatten(v)
}

// flatten walks nested maps into dotted names, sorted. An array counts as one
// key, and the maps in it add their own keys under its name. A bare value has
// no name.
func flatten(v any) ([]entry, error) {
	var out []entry
	var walk func(name string, v any)
	walk = func(name string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				walk(join(name, k), child)
			}
		case []map[string]any:
			for _, item := range x {
				walk(name, item)
			}
		case []any:
			e := entry{name: name}
			nested := false
			for _, item := range x {
				switch item.(type) {
				case map[string]any, []any, []map[string]any:
					nested = true
					walk(name, item)
				default:
					e.values = append(e.values, scalar(item)...)
				}
			}
			if !nested || len(e.values) > 0 {
				out = append(out, e)
			}
		default:
			out = append(out, entry{name: name, values: scalar(v)})
		}
	}
	walk("", v)
	sort.SliceStable(out, func(i, j int) bool { return out[i].name < out[j].name })
	return named(out)
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func scalar(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return []string{x}
	case float64:
		return []string{strconv.FormatFloat(x, 'f', -1, 64)}
	default:
		return []string{fmt.Sprint(x)}
	}
}

// parseYAML reads every document of a YAML file. It walks the nodes instead
// of decoding into maps, so values stay as the file spells them.
func parseYAML(data []byte) ([]entry, error) {
	var out []entry
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return append(out, yamlLines(normal(data), out)...), fmt.Errorf("YAML is %w", errSyntax)
		}
		for _, n := range doc.Content {
			out = append(out, yamlEntries("", n)...)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoNames
	}
	return named(out)
}

// named leaves out the entries without a name, and tells when there were any.
func named(entries []entry) ([]entry, error) {
	out := slices.DeleteFunc(slices.Clone(entries), func(e entry) bool { return e.name == "" })
	if len(out) < len(entries) {
		return out, ErrNoNames
	}
	return out, nil
}

var (
	// yamlLine is a key and what follows it on the line.
	yamlLine = regexp.MustCompile(`^\s*(?:-\s+)*("[^"]+"|'[^']+'|[\w./$-]+)\s*:\s+(\S.*)$`)
	// yamlProperties are the tag and the anchor in front of a value.
	yamlProperties = regexp.MustCompile(`^(?:[!&]\S*\s+)+`)
)

// yamlLines takes the plain values of a broken YAML file, those that stand on
// one line with their key, unless known has them. One mistake makes the parser
// refuse the whole file, while the other lines still hold what they seem to.
func yamlLines(text string, known []entry) []entry {
	var out []entry
	for _, line := range strings.Split(text, "\n") {
		m := yamlLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		v, ok := plainYAML(yamlProperties.ReplaceAllString(m[2], ""))
		if !ok || slices.ContainsFunc(known, func(e entry) bool { return slices.Contains(e.values, v) }) {
			continue
		}
		out = append(out, entry{name: strings.Trim(m[1], `"'`), values: []string{v}})
	}
	return out
}

// plainYAML reads a value up to its comment. It is none when it goes on below,
// holds others or is a placeholder of a template.
func plainYAML(s string) (string, bool) {
	switch s[0] {
	case '"':
		end := closingQuote(s[1:])
		if end < 0 {
			return "", false
		}
		v, err := strconv.Unquote(s[:end+2])
		if err != nil {
			v = s[1 : end+1]
		}
		s = v
	case '\'':
		end := yamlQuoted.FindString(s)
		if end == "" {
			return "", false
		}
		s = strings.ReplaceAll(end[1:len(end)-1], "''", "'")
	case '|', '>', '[', '{', '*', '&', '!', '#':
		return "", false
	default:
		if i := strings.Index(s, " #"); i >= 0 {
			s = s[:i]
		}
		if s = strings.TrimSpace(s); s == "~" || s == "null" {
			return "", false
		}
	}
	return s, s != "" && !strings.Contains(s, "{{")
}

var yamlQuoted = regexp.MustCompile(`^'(?:[^']|'')*'`)

func yamlEntries(name string, n *yaml.Node) []entry {
	switch n.Kind {
	case yaml.MappingNode:
		var out []entry
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, yamlEntries(join(name, n.Content[i].Value), n.Content[i+1])...)
		}
		return out
	case yaml.SequenceNode:
		var out []entry
		e := entry{name: name}
		for _, item := range n.Content {
			if item.Kind == yaml.ScalarNode {
				e.values = append(e.values, yamlScalar(item)...)
				continue
			}
			out = append(out, yamlEntries(name, item)...)
		}
		if len(out) == 0 || len(e.values) > 0 {
			out = append([]entry{e}, out...)
		}
		return out
	case yaml.AliasNode:
		// The anchor's own place gives its values. Only a scalar is repeated
		// under this name: following the rest could go on without end.
		if n.Alias != nil && n.Alias.Kind == yaml.ScalarNode {
			return []entry{{name: name, values: yamlScalar(n.Alias)}}
		}
		return nil
	default:
		return []entry{{name: name, values: yamlScalar(n)}}
	}
}

func yamlScalar(n *yaml.Node) []string {
	if n.Tag == "!!null" {
		return nil
	}
	return []string{n.Value}
}
