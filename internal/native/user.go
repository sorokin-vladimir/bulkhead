package native

import (
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// BuildUser translates a projection of rules that hold in every folder into
// the person's own Claude Code settings. Codex has none there but hooks.
func BuildUser(proj core.Projection) Plan {
	plan := Plan{}
	c := &plan.Claude
	for _, rule := range proj.Paths {
		for _, pat := range unfold(rule.Pattern) {
			path, ok := everywhere(rules.KindOf(rule.Pattern), pat)
			switch {
			case !ok:
			case rule.Access == core.NoAccess:
				c.ban(path)
			default:
				c.Deny = append(c.Deny, "Edit("+path+")")
			}
		}
	}
	c.Deny = without(c.Deny, nil)
	c.Ask = append(c.Ask, claudeAsk...)
	return plan
}

// everywhere is a pattern as the user settings of Claude Code spell it. A name
// is looked for in the whole home folder: a bare **/name holds only below the
// folder a session starts in. ok is false for a pattern from a project's root,
// which would start in ~/.claude there.
func everywhere(kind rules.Kind, pat string) (path string, ok bool) {
	switch kind {
	case rules.Basename:
		return "~/**/" + pat, true
	case rules.Home:
		return pat, true
	case rules.Absolute:
		return "/" + pat, true
	default:
		return "", false
	}
}
