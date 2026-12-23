// Package native turns the path rules modules project into the hosts' own
// bans: Claude Code permission rules and sandbox settings, and a Codex
// permission profile.
package native

import (
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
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

// Plan is the native form of a projection for one project.
type Plan struct {
	// Claude goes into .claude/settings.json, which the team commits.
	Claude Claude
	// Local goes into .claude/settings.local.json, which stays with the
	// person: rules from their user config are theirs, not the project's.
	Local           Claude
	Codex           []Entry
	Expanded        []core.Expansion
	SkippedForCodex []string
	// ReadonlyGlobs are read-only patterns the Codex profile cannot hold, as
	// it takes read access only for an exact path; the hook holds them.
	ReadonlyGlobs []string
}

// claudeFor is the Claude settings a rule goes into.
func (p *Plan) claudeFor(rule core.PathRule) *Claude {
	if rule.Personal {
		return &p.Local
	}
	return &p.Claude
}

// origin is the pattern a rule came from, as the config spells it.
func origin(rule core.PathRule) string {
	if rule.File {
		return rule.From
	}
	return rule.Pattern
}

// codex adds profile entries for a rule. A personal rule stays out of the
// committed profile; the hook holds it.
func (p *Plan) codex(rule core.PathRule, entries ...Entry) {
	if rule.Personal {
		p.skipCodex(origin(rule))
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

// Build translates a projection into the hosts' own rules. Bans come before
// read-only rules, so a path both bans keeps its stricter entry in Codex.
func Build(proj core.Projection) Plan {
	plan := Plan{Expanded: proj.Expanded}
	for _, rule := range proj.Paths {
		if rule.Access != core.NoAccess {
			continue
		}
		c := plan.claudeFor(rule)
		if rule.File {
			c.ban("/" + rule.Pattern)
			plan.codex(rule, Entry{rule.Pattern, "deny"})
			continue
		}
		for _, pat := range unfold(rule.Pattern) {
			// The whole pattern decides the kind: a part of it may have no
			// slash and still be anchored.
			switch rules.KindOf(rule.Pattern) {
			case rules.Basename:
				c.ban("**/" + pat)
				plan.codex(rule, Entry{pat, "deny"}, Entry{"**/" + pat, "deny"})
			case rules.Anchored:
				c.ban("/" + pat)
				plan.codex(rule, Entry{pat, "deny"})
			case rules.Home:
				c.ban(pat)
				plan.skipCodex(rule.Pattern)
			case rules.Absolute:
				c.ban("/" + pat)
				plan.skipCodex(rule.Pattern)
			}
		}
	}
	plan.addReadonly(proj.Paths)
	plan.Claude.Ask = append(plan.Claude.Ask, claudeAsk...)
	plan.Local.Deny = without(plan.Local.Deny, plan.Claude.Deny)
	plan.Local.DenyWrite = without(plan.Local.DenyWrite, plan.Claude.DenyWrite)
	return plan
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
// denied: the ban wins. Codex refuses the whole config over a glob with read
// access, so globs stay out of the profile.
func (p *Plan) addReadonly(paths []core.PathRule) {
	denied := map[string]bool{}
	for _, e := range p.Codex {
		denied[e.Path] = true
	}
	for _, rule := range paths {
		if rule.Access != core.ReadOnly {
			continue
		}
		c := p.claudeFor(rule)
		read := func(path string) {
			switch {
			case denied[path]:
			case rule.Personal || !hasGlob(path):
				p.codex(rule, Entry{path, "read"})
			case !rule.Guard && !slices.Contains(p.ReadonlyGlobs, path):
				p.ReadonlyGlobs = append(p.ReadonlyGlobs, path)
			}
		}
		for _, pat := range unfold(rule.Pattern) {
			switch rules.KindOf(rule.Pattern) {
			case rules.Basename:
				c.Deny = append(c.Deny, "Edit(**/"+pat+")")
				if !hasGlob(pat) {
					read(pat)
				}
				read("**/" + pat)
			case rules.Anchored:
				c.Deny = append(c.Deny, "Edit(/"+pat+")")
				read(strings.TrimSuffix(pat, "/**"))
			case rules.Home:
				c.Deny = append(c.Deny, "Edit("+pat+")")
				if !rule.Guard {
					p.skipCodex(rule.Pattern)
				}
			case rules.Absolute:
				c.Deny = append(c.Deny, "Edit(/"+pat+")")
				if !rule.Guard {
					p.skipCodex(rule.Pattern)
				}
			}
			if path, ok := sandboxPath(pat); ok {
				c.DenyWrite = append(c.DenyWrite, path)
			}
		}
	}
}

// hasGlob reports a pattern that is more than an exact path. Braces that
// unfold left in place count too.
func hasGlob(pat string) bool { return strings.ContainsAny(pat, "*?[{") }

// sandboxPath is a pattern in the form of Claude Code sandbox paths: a file,
// or a directory for a trailing /**. Other globs have none; the Edit rule
// still reaches the sandbox.
func sandboxPath(pat string) (string, bool) {
	pat = strings.TrimSuffix(pat, "/**")
	if hasGlob(pat) {
		return "", false
	}
	switch rules.KindOf(pat) {
	case rules.Basename, rules.Anchored:
		return "./" + pat, true
	default:
		return pat, true
	}
}
