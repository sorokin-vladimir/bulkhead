package secrets

import (
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// ProjectUser implements core.UserProjector. Unlike Project it lists no files,
// so it cannot replace a glob by those it covers: a rule an allow may open a
// file of stays with the hook, as the host's ban would keep that file closed.
func (m *Module) ProjectUser() core.Projection {
	var out core.Projection
	allow := m.set.Exceptions()
	for _, rule := range m.set.Protected() {
		opens := func(a rules.Rule) bool { return m.mayOpen(rule, a) }
		if rules.KindOf(rule.Pattern) == rules.Anchored || slices.ContainsFunc(allow, opens) {
			out.HookOnly = append(out.HookOnly, rule.Pattern)
			continue
		}
		out.Paths = append(out.Paths, core.PathRule{Pattern: rule.Pattern, Access: core.NoAccess})
	}
	for _, rule := range m.set.Readonly() {
		guard := rule.Source == rules.GuardSource
		if rules.KindOf(rule.Pattern) == rules.Anchored {
			if !guard {
				out.HookOnly = append(out.HookOnly, rule.Pattern)
			}
			continue
		}
		out.Paths = append(out.Paths, core.PathRule{Pattern: rule.Pattern, Access: core.ReadOnly, Guard: guard})
	}
	return out
}

// mayOpen tells whether allow could open a file that rule protects. When in
// doubt it says yes: the hook knows for sure.
func (m *Module) mayOpen(rule, allow rules.Rule) bool {
	if allow.Source != config.UserSource {
		// The built-in lists do not overlap, and a built-in allow gives way to
		// a protect rule without a glob.
		return rule.Source != rules.DefaultSource && strings.ContainsAny(rule.Pattern, "*?[{")
	}
	named := func(r rules.Rule) bool {
		kind := rules.KindOf(r.Pattern)
		return kind == rules.Basename || kind == rules.Anchored
	}
	if named(rule) || named(allow) {
		return true
	}
	a, b := m.fixedPart(rule.Pattern), m.fixedPart(allow.Pattern)
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// fixedPart is the absolute path pat starts with, up to its first glob.
func (m *Module) fixedPart(pat string) string {
	if rest, ok := strings.CutPrefix(pat, "~/"); ok {
		pat = strings.TrimSuffix(m.home, "/") + "/" + rest
	}
	if i := strings.IndexAny(pat, "*?[{"); i >= 0 {
		pat = pat[:i]
	}
	return rules.Fold(pat)
}
