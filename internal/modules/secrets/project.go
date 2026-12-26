package secrets

import (
	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Project implements core.Projector: protected paths lose reading and
// changing, read-only paths lose changing. No host can carve an exception
// out of a ban, so a glob that also covers an allowed file in the project is
// replaced by the protected files that exist now.
func (m *Module) Project() (core.Projection, error) {
	files, _, err := m.set.Walk(m.set.Root())
	if err != nil {
		return core.Projection{}, err
	}
	var out core.Projection
	for _, rule := range m.set.Protected() {
		personal := rule.Source == config.UserSource
		kind := rules.KindOf(rule.Pattern)
		if kind == rules.Basename || kind == rules.Anchored {
			if covered, overlaps := coverage(m.set, rule, files); overlaps {
				out.Expanded = append(out.Expanded, core.Expansion{Pattern: rule.Pattern, Files: covered})
				for _, rel := range covered {
					out.Paths = append(out.Paths, core.PathRule{
						Pattern: rel, Access: core.NoAccess, Personal: personal, File: true, From: rule.Pattern,
					})
				}
				continue
			}
		}
		out.Paths = append(out.Paths, core.PathRule{Pattern: rule.Pattern, Access: core.NoAccess, Personal: personal})
	}
	for _, rule := range m.set.Readonly() {
		out.Paths = append(out.Paths, core.PathRule{
			Pattern:  rule.Pattern,
			Access:   core.ReadOnly,
			Personal: rule.Source == config.UserSource,
			Guard:    rule.Source == rules.GuardSource,
		})
	}
	return out, nil
}

// coverage lists the project files rule protects, and whether it also covers
// an allowed file: then the glob cannot go to the host as it is.
func coverage(set *rules.Set, rule rules.Rule, files []rules.File) ([]string, bool) {
	var covered []string
	overlaps := false
	for _, f := range set.Covered(rule, files) {
		if set.AllowedFile(f) {
			overlaps = true
			continue
		}
		covered = append(covered, f.Rel)
	}
	return covered, overlaps
}
