// Package native turns secret-guard rules into the hosts' own read bans:
// Claude Code permission rules and sandbox settings, and a Codex permission
// profile. Neither host can carve an exception out of a deny glob, so a glob
// that covers an allowed file in the project is expanded into the protected
// files that exist now.
package native

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/config"
	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

// Entry is one path of a Codex permission profile, relative to the workspace root.
type Entry struct {
	Path   string
	Access string
}

// Claude is what goes into Claude Code settings.
type Claude struct {
	Deny      []string // permissions.deny
	Ask       []string // permissions.ask
	DenyWrite []string // sandbox.filesystem.denyWrite
}

// Expansion records a glob replaced by the files it covered at build time.
type Expansion struct {
	Pattern string
	Files   []string
}

// Plan is the native form of a rule set for one project.
type Plan struct {
	// Claude goes into .claude/settings.json, which the team commits.
	Claude Claude
	// Local goes into .claude/settings.local.json, which stays with the
	// person: rules from their global config are theirs, not the project's.
	Local           Claude
	Codex           []Entry
	Expanded        []Expansion
	SkippedForCodex []string
}

// personal reports a rule from the person's global config.
func personal(rule rules.Rule) bool { return rule.Source == config.GlobalSource }

// claudeFor is the Claude settings a rule goes into.
func (p *Plan) claudeFor(rule rules.Rule) *Claude {
	if personal(rule) {
		return &p.Local
	}
	return &p.Claude
}

// codex adds profile entries for a rule. A personal rule stays out of the
// committed profile; the hook holds it.
func (p *Plan) codex(rule rules.Rule, entries ...Entry) {
	if personal(rule) {
		p.skipCodex(rule.Pattern)
		return
	}
	p.Codex = append(p.Codex, entries...)
}

func (p *Plan) skipCodex(pattern string) {
	if !slices.Contains(p.SkippedForCodex, pattern) {
		p.SkippedForCodex = append(p.SkippedForCodex, pattern)
	}
}

// claudeAsk are tools that can show a secret no Read rule or hook filters.
// The VS Code extension reads the integrated terminal, so a `cat .env` typed
// there would reach the agent; with ask, the person sees the text first.
var claudeAsk = []string{"mcp__claude-vscode__getTerminalCommands"}

// skipDirs are not walked when a glob is expanded.
var skipDirs = map[string]bool{".git": true, "node_modules": true}

// Build translates the protect and read-only rules of set for the project at
// set.Root().
func Build(set *rules.Set) (Plan, error) {
	files, err := Files(set.Root())
	if err != nil {
		return Plan{}, err
	}
	var plan Plan
	for _, rule := range set.Protected() {
		c := plan.claudeFor(rule)
		kind := rules.KindOf(rule.Pattern)
		if kind == rules.Basename || kind == rules.Anchored {
			if covered, overlaps := coverage(set, rule, files); overlaps {
				plan.Expanded = append(plan.Expanded, Expansion{rule.Pattern, covered})
				for _, rel := range covered {
					c.ban("/" + rel)
					plan.codex(rule, Entry{rel, "deny"})
				}
				continue
			}
		}
		switch kind {
		case rules.Basename:
			c.ban("**/" + rule.Pattern)
			plan.codex(rule, Entry{rule.Pattern, "deny"}, Entry{"**/" + rule.Pattern, "deny"})
		case rules.Anchored:
			c.ban("/" + rule.Pattern)
			plan.codex(rule, Entry{rule.Pattern, "deny"})
		case rules.Home:
			c.ban(rule.Pattern)
			plan.skipCodex(rule.Pattern)
		case rules.Absolute:
			c.ban("/" + rule.Pattern)
			plan.skipCodex(rule.Pattern)
		}
	}
	plan.addReadonly(set.Readonly())
	plan.Claude.Ask = append(plan.Claude.Ask, claudeAsk...)
	plan.Local.Deny = without(plan.Local.Deny, plan.Claude.Deny)
	plan.Local.DenyWrite = without(plan.Local.DenyWrite, plan.Claude.DenyWrite)
	return plan, nil
}

// ban denies reading and changing path.
func (c *Claude) ban(path string) {
	c.Deny = append(c.Deny, "Read("+path+")", "Edit("+path+")")
}

// without is items minus what shared already holds: a personal rule the
// committed file has anyway is not repeated in the local one.
func without(items, shared []string) []string {
	var out []string
	for _, s := range items {
		if !slices.Contains(shared, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// addReadonly bans changes to read-only files and keeps reads open: an Edit
// rule alone in Claude Code, which its sandbox also applies to commands, and
// read access in the Codex profile. A path the profile already denies stays
// denied: protect wins.
func (p *Plan) addReadonly(readonly []rules.Rule) {
	denied := map[string]bool{}
	for _, e := range p.Codex {
		denied[e.Path] = true
	}
	for _, rule := range readonly {
		pat := rule.Pattern
		c := p.claudeFor(rule)
		read := func(paths ...string) {
			for _, path := range paths {
				if !denied[path] {
					p.codex(rule, Entry{path, "read"})
				}
			}
		}
		switch rules.KindOf(pat) {
		case rules.Basename:
			c.Deny = append(c.Deny, "Edit(**/"+pat+")")
			read(pat, "**/"+pat)
		case rules.Anchored:
			c.Deny = append(c.Deny, "Edit(/"+pat+")")
			read(strings.TrimSuffix(pat, "/**"))
		case rules.Home:
			c.Deny = append(c.Deny, "Edit("+pat+")")
			if rule.Source != rules.GuardSource {
				p.skipCodex(pat)
			}
		case rules.Absolute:
			c.Deny = append(c.Deny, "Edit(/"+pat+")")
			if rule.Source != rules.GuardSource {
				p.skipCodex(pat)
			}
		}
		if path, ok := sandboxPath(pat); ok {
			c.DenyWrite = append(c.DenyWrite, path)
		}
	}
}

// sandboxPath is a pattern in the form of Claude Code sandbox paths: a file,
// or a directory for a trailing /**. Other globs have none; the Edit rule
// still reaches the sandbox.
func sandboxPath(pat string) (string, bool) {
	pat = strings.TrimSuffix(pat, "/**")
	if strings.ContainsAny(pat, "*?[{") {
		return "", false
	}
	switch rules.KindOf(pat) {
	case rules.Basename, rules.Anchored:
		return "./" + pat, true
	default:
		return pat, true
	}
}

// coverage lists the project files rule protects, and whether it also covers
// an allowed file: then the glob cannot go to the host as it is.
func coverage(set *rules.Set, rule rules.Rule, files []string) ([]string, bool) {
	var covered []string
	overlaps := false
	for _, rel := range files {
		abs := filepath.Join(set.Root(), rel)
		if !set.MatchesRule(rule, abs) {
			continue
		}
		if set.Allowed(abs) {
			overlaps = true
			continue
		}
		covered = append(covered, rel)
	}
	return covered, overlaps
}

// Files lists the files under root, slash-separated and relative.
func Files(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}
