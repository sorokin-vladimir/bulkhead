// Package native turns secret-guard rules into the hosts' own read bans:
// Claude Code permission rules and sandbox settings, and a Codex permission
// profile. Neither host can carve an exception out of a deny glob, so a glob
// that covers an allowed file in the project is expanded into the protected
// files that exist now.
package native

import (
	"io/fs"
	"path/filepath"
	"strings"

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
	Claude          Claude
	Codex           []Entry
	Expanded        []Expansion
	SkippedForCodex []string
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
		kind := rules.KindOf(rule.Pattern)
		if kind == rules.Basename || kind == rules.Anchored {
			if covered, overlaps := coverage(set, rule, files); overlaps {
				plan.Expanded = append(plan.Expanded, Expansion{rule.Pattern, covered})
				for _, rel := range covered {
					plan.addClaude("/" + rel)
					plan.Codex = append(plan.Codex, Entry{rel, "deny"})
				}
				continue
			}
		}
		switch kind {
		case rules.Basename:
			plan.addClaude("**/" + rule.Pattern)
			plan.Codex = append(plan.Codex, Entry{rule.Pattern, "deny"}, Entry{"**/" + rule.Pattern, "deny"})
		case rules.Anchored:
			plan.addClaude("/" + rule.Pattern)
			plan.Codex = append(plan.Codex, Entry{rule.Pattern, "deny"})
		case rules.Home:
			plan.addClaude(rule.Pattern)
			plan.SkippedForCodex = append(plan.SkippedForCodex, rule.Pattern)
		case rules.Absolute:
			plan.addClaude("/" + rule.Pattern)
			plan.SkippedForCodex = append(plan.SkippedForCodex, rule.Pattern)
		}
	}
	plan.addReadonly(set.Readonly())
	plan.Claude.Ask = append(plan.Claude.Ask, claudeAsk...)
	return plan, nil
}

func (p *Plan) addClaude(path string) {
	p.Claude.Deny = append(p.Claude.Deny, "Read("+path+")", "Edit("+path+")")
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
	codex := func(path string) {
		if !denied[path] {
			p.Codex = append(p.Codex, Entry{path, "read"})
		}
	}
	for _, rule := range readonly {
		pat := rule.Pattern
		switch rules.KindOf(pat) {
		case rules.Basename:
			p.Claude.Deny = append(p.Claude.Deny, "Edit(**/"+pat+")")
			codex(pat)
			codex("**/" + pat)
		case rules.Anchored:
			p.Claude.Deny = append(p.Claude.Deny, "Edit(/"+pat+")")
			codex(strings.TrimSuffix(pat, "/**"))
		case rules.Home:
			p.Claude.Deny = append(p.Claude.Deny, "Edit("+pat+")")
			if rule.Source != rules.GuardSource {
				p.SkippedForCodex = append(p.SkippedForCodex, pat)
			}
		case rules.Absolute:
			p.Claude.Deny = append(p.Claude.Deny, "Edit(/"+pat+")")
			if rule.Source != rules.GuardSource {
				p.SkippedForCodex = append(p.SkippedForCodex, pat)
			}
		}
		if path, ok := sandboxPath(pat); ok {
			p.Claude.DenyWrite = append(p.Claude.DenyWrite, path)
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
