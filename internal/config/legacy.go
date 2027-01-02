package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/cippus/internal/files"
)

// The files secret-guard, which cippus grew out of, read. Other tools of
// the same author keep their own sections there, so only [secret_guard] is
// taken, and the files stay as they are: secret-guard may still run in other
// projects.

// LegacyUserPath is secret-guard's config for the given home directory.
func LegacyUserPath(home string) string {
	return filepath.Join(home, ".config", "sorokin-skills", "config.toml")
}

// LegacyProjectPath is secret-guard's project config.
func LegacyProjectPath(root string) string {
	return filepath.Join(root, ".sorokin-skills.toml")
}

type legacyFile struct {
	SecretGuard struct {
		Protect     []string `toml:"protect"`
		Allow       []string `toml:"allow"`
		Readonly    []string `toml:"readonly"`
		UseDefaults *bool    `toml:"use_defaults"`
		RulesUpdate string   `toml:"rules_update"`
	} `toml:"secret_guard"`
}

// readLegacy reads the [secret_guard] section of a secret-guard config. ok is
// false when the file or the section is missing.
func readLegacy(path string) (legacyFile, bool, error) {
	var f legacyFile
	md, err := toml.DecodeFile(path, &f)
	if errors.Is(err, fs.ErrNotExist) {
		return f, false, nil
	}
	if err != nil {
		return f, false, fmt.Errorf("read %s: %w", path, err)
	}
	return f, md.IsDefined("secret_guard"), nil
}

// Legacy is what a config of secret-guard still holds.
type Legacy struct {
	// Movable is true while install would move its settings: the cippus
	// config that takes them does not exist yet.
	Movable bool
	// NotMoved are the rules that the cippus configs do not have and
	// install does not move.
	NotMoved []NotMoved
	// text is the cippus config to write when Movable.
	text string
}

// NotMoved is a setting of secret-guard that stays behind.
type NotMoved struct {
	Why  string
	What string
	// Advice is how to keep it; Line, when there is one, is what to paste.
	Advice string
	Line   string
}

func (n NotMoved) String() string {
	s := n.Why + ": " + n.What + "; " + n.Advice
	if n.Line != "" {
		s += ": " + n.Line
	}
	return s
}

// notMoved is NotMoved as lines for the person.
func (l Legacy) notMoved() []string {
	var out []string
	for _, n := range l.NotMoved {
		out = append(out, n.String())
	}
	return out
}

const (
	noDefaults = "use_defaults = false"
	mayNot     = "not moved, since a project config may not weaken the protection"
)

func cameFirst(to string) string { return "not moved, since " + to + " was there first" }

// LegacyUser looks at secret-guard's user config; ok is false when it has no
// settings of secret-guard.
func LegacyUser(home string) (l Legacy, ok bool, err error) {
	f, ok, err := readLegacy(LegacyUserPath(home))
	if err != nil || !ok {
		return l, false, err
	}
	sg := f.SecretGuard
	to := UserPath(home)
	if !exists(to) {
		l.text = render(sg.RulesUpdate, sg.UseDefaults, sg.Protect, sg.Readonly, sg.Allow)
		l.Movable = l.text != ""
		return l, true, nil
	}
	cfg, err := Load(home)
	if err != nil {
		return l, true, err
	}
	same := func(p string) []string { return []string{p} }
	l.leave(to, KeyProtect, sg.Protect, cfg.Protect, same)
	l.leave(to, KeyReadonly, sg.Readonly, cfg.Readonly, same)
	l.leave(to, KeyAllow, sg.Allow, cfg.Allow, same)
	if sg.UseDefaults != nil && !*sg.UseDefaults && cfg.UseDefaults {
		l.NotMoved = append(l.NotMoved, NotMoved{Why: cameFirst(to), What: noDefaults, Advice: "add it to [secrets] there if you still want it"})
	}
	return l, true, nil
}

// LegacyProject looks at secret-guard's project config. Entries that would
// weaken the protection never move, since a project config may not do that;
// the lines say how to keep them in the user config, bound to this project.
func LegacyProject(home, root string) (l Legacy, ok bool, err error) {
	f, ok, err := readLegacy(LegacyProjectPath(root))
	if err != nil || !ok {
		return l, false, err
	}
	sg := f.SecretGuard
	cfg, err := Load(home, root)
	if err != nil {
		return l, true, err
	}
	bound := func(p string) []string { return []string{p, boundTo(home, root, p)} }
	if to := ProjectPath(root); exists(to) {
		l.leave(filepath.Base(to), KeyProtect, sg.Protect, cfg.Protect, bound)
		l.leave(filepath.Base(to), KeyReadonly, sg.Readonly, cfg.Readonly, bound)
	} else {
		l.text = render(sg.RulesUpdate, nil, sg.Protect, sg.Readonly, nil)
		l.Movable = l.text != ""
	}
	if allow := absent(sg.Allow, cfg.Allow, bound); len(allow) > 0 {
		here := make([]string, len(allow))
		for i, p := range allow {
			here[i] = boundTo(home, root, p)
		}
		l.NotMoved = append(l.NotMoved, NotMoved{Why: mayNot, What: "allow " + renderList(allow),
			Advice: "to keep it for this project, add to [secrets] in " + UserPath(home), Line: "allow = " + renderList(here)})
	}
	if sg.UseDefaults != nil && !*sg.UseDefaults && cfg.UseDefaults {
		l.NotMoved = append(l.NotMoved, NotMoved{Why: mayNot, What: noDefaults,
			Advice: "it cannot be kept for this project alone: to drop the built-in list in every project, add to [secrets] in " + UserPath(home), Line: noDefaults})
	}
	return l, true, nil
}

// leave notes the patterns of a list that the config at to does not have.
func (l *Legacy) leave(to, key string, old []string, now []Entry, forms func(string) []string) {
	if list := absent(old, now, forms); len(list) > 0 {
		l.NotMoved = append(l.NotMoved, NotMoved{Why: cameFirst(to), What: key + " " + renderList(list),
			Advice: "add to " + key + " under [secrets] there what you still want"})
	}
}

// absent are the patterns of old that now holds in none of their forms.
func absent(old []string, now []Entry, forms func(string) []string) []string {
	var out []string
	for _, p := range old {
		if !slices.ContainsFunc(now, func(e Entry) bool { return slices.Contains(forms(p), e.Pattern) }) {
			out = append(out, p)
		}
	}
	return out
}

// exists is true also for a file that cannot be looked at: it is not one to
// write over.
func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// MigrateUser moves the user settings of bulkhead, or else of secret-guard,
// into the cippus user config, once: only while that file does not exist yet.
// It returns lines for the person: what moved, and what did not and is
// missing there.
func MigrateUser(home string) ([]string, error) {
	taken, err := takeOverUser(home)
	if err != nil {
		return nil, err
	}
	l, ok, err := LegacyUser(home)
	if err != nil || !ok || !l.Movable {
		return append(taken, l.notMoved()...), err
	}
	if err := writeNew(UserPath(home), l.text); err != nil {
		return nil, err
	}
	moved := fmt.Sprintf("moved your secret-guard settings from %s to %s; the old file stays as it is", LegacyUserPath(home), UserPath(home))
	return append([]string{moved}, l.notMoved()...), nil
}

// MigrateProject moves the project's settings into .cippus.toml in the same
// way, except for those of secret-guard that would weaken the protection.
func MigrateProject(home, root string) ([]string, error) {
	taken, err := takeOverProject(root)
	if err != nil {
		return nil, err
	}
	l, ok, err := LegacyProject(home, root)
	if err != nil || !ok || !l.Movable {
		return append(taken, l.notMoved()...), err
	}
	if err := writeNew(ProjectPath(root), l.text); err != nil {
		return nil, err
	}
	moved := fmt.Sprintf("moved the project's secret-guard settings from %s to %s; commit it, the old file stays as it is",
		filepath.Base(LegacyProjectPath(root)), filepath.Base(ProjectPath(root)))
	return append([]string{moved}, l.notMoved()...), nil
}

// boundTo is a pattern of the project at root rewritten to name the same
// files from the user config, which applies to every project.
func boundTo(home, root, pattern string) string {
	base := files.Tilde(home, root)
	switch {
	case strings.HasPrefix(pattern, "~/"), strings.HasPrefix(pattern, "/"):
		return pattern
	case strings.Contains(pattern, "/"):
		return base + "/" + pattern
	default:
		return base + "/**/" + pattern
	}
}

// render writes a fresh cippus config; empty when there is nothing to say.
func render(rulesUpdate string, useDefaults *bool, protect, readonly, allow []string) string {
	var b strings.Builder
	if rulesUpdate != "" {
		fmt.Fprintf(&b, "rules_update = %s\n", strconv.Quote(rulesUpdate))
	}
	var s strings.Builder
	if useDefaults != nil && !*useDefaults {
		s.WriteString("use_defaults = false\n")
	}
	for _, l := range []struct {
		key  string
		list []string
	}{{KeyProtect, protect}, {KeyReadonly, readonly}, {KeyAllow, allow}} {
		if len(l.list) > 0 {
			fmt.Fprintf(&s, "%s = %s\n", l.key, renderList(l.list))
		}
	}
	if s.Len() > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("[" + sectionSecrets + "]\n" + s.String())
	}
	return b.String()
}

func renderList(values []string) string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = quoted(v)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

func writeNew(path, text string) error {
	var check file
	if _, err := toml.Decode(text, &check); err != nil {
		return fmt.Errorf("the moved settings would not be valid: %w", err)
	}
	return files.Write(path, []byte(text))
}
