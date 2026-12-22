package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// The files secret-guard, which bulkhead grew out of, read. Other tools of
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

// MigrateUser moves secret-guard's user settings into the bulkhead user
// config, once: only while that file does not exist yet. It returns lines
// for the person, or none when there was nothing to move.
func MigrateUser(home string) ([]string, error) {
	to := UserPath(home)
	if _, err := os.Stat(to); err == nil {
		return nil, nil
	}
	from := LegacyUserPath(home)
	f, ok, err := readLegacy(from)
	if err != nil || !ok {
		return nil, err
	}
	sg := f.SecretGuard
	text := render(sg.RulesUpdate, sg.UseDefaults, sg.Protect, sg.Readonly, sg.Allow)
	if text == "" {
		return nil, nil
	}
	if err := writeNew(to, text); err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("moved your secret-guard settings from %s to %s; the old file stays as it is", from, to)}, nil
}

// MigrateProject moves secret-guard's project settings into .bulkhead.toml,
// once: only while that file does not exist yet. Entries that would weaken
// the protection are not moved, since a project config may not do that; the
// lines say how to keep them in the user config, bound to this project.
func MigrateProject(home, root string) ([]string, error) {
	to := ProjectPath(root)
	if _, err := os.Stat(to); err == nil {
		return nil, nil
	}
	from := LegacyProjectPath(root)
	f, ok, err := readLegacy(from)
	if err != nil || !ok {
		return nil, err
	}
	sg := f.SecretGuard
	var out []string
	if text := render(sg.RulesUpdate, nil, sg.Protect, sg.Readonly, nil); text != "" {
		if err := writeNew(to, text); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("moved the project's secret-guard settings from %s to %s; commit it, the old file stays as it is",
			filepath.Base(from), filepath.Base(to)))
	}
	if len(sg.Allow) > 0 {
		bound := make([]string, len(sg.Allow))
		for i, p := range sg.Allow {
			bound[i] = boundTo(home, root, p)
		}
		out = append(out, "not moved, since a project config may not weaken the protection: allow "+renderList(sg.Allow)+
			"; to keep it for this project, add to [secrets] in "+UserPath(home)+": allow = "+renderList(bound))
	}
	if sg.UseDefaults != nil && !*sg.UseDefaults {
		out = append(out, "not moved: use_defaults = false; only your user config may drop the built-in list, and there it applies to every project")
	}
	return out, nil
}

// boundTo is a pattern of the project at root rewritten to name the same
// files from the user config, which applies to every project.
func boundTo(home, root, pattern string) string {
	base := filepath.ToSlash(root)
	if rel, err := filepath.Rel(home, root); err == nil && !strings.HasPrefix(rel, "..") {
		base = "~/" + filepath.ToSlash(rel)
	}
	switch {
	case strings.HasPrefix(pattern, "~/"), strings.HasPrefix(pattern, "/"):
		return pattern
	case strings.Contains(pattern, "/"):
		return base + "/" + pattern
	default:
		return base + "/**/" + pattern
	}
}

// render writes a fresh bulkhead config; empty when there is nothing to say.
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
		b.WriteString(secretsHeader + "\n" + s.String())
	}
	return b.String()
}

func writeNew(path, text string) error {
	var check file
	if _, err := toml.Decode(text, &check); err != nil {
		return fmt.Errorf("the moved settings would not be valid: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(text), 0o644)
}
