package claude

import (
	"fmt"

	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/install"
	"github.com/sorokin-vladimir/cippus/internal/native"
)

const fix = "cippus install --host claude"

// Check implements host.Adapter. Rules and hooks share a line while both are
// fine.
func (a Adapter) Check(p host.Project) []host.Finding {
	state := a.Hooks(p)
	rules := check(p, state == host.HooksCurrent)
	rules.Check, rules.Title = CheckClaude, a.Title()
	out := []host.Finding{rules}
	if rules.Status != host.OK || state != host.HooksCurrent {
		if f, ok := host.HooksFinding(state, a.Title(), "", fix); ok {
			out = append(out, f)
		}
	}
	data, err := host.ReadFile(p.Root, SettingsRel)
	if old := install.Predecessors(data, nil); err == nil && old != "" {
		out = append(out, host.Finding{Status: host.Warn, Check: host.CheckLegacy, Title: a.Title(),
			Summary: old + " hooks are still in " + SettingsRel, Run: fix})
	}
	return out
}

// broken is a file that keeps the rules from being checked.
func broken(format string, args ...any) host.Finding {
	return host.Finding{Status: host.Fail, Summary: fmt.Sprintf(format, args...)}
}

// wrong is a set of rules another install, run, puts right.
func wrong(run string, rules []string, format string, args ...any) host.Finding {
	return host.Finding{Status: host.Fail, Summary: fmt.Sprintf(format, args...), Items: rules, Run: run}
}

func check(p host.Project, hooked bool) host.Finding {
	plan := native.Build(p.Projection)
	data, err := host.ReadFile(p.Root, SettingsRel)
	if err != nil {
		return broken("%v", err)
	}
	if data == nil {
		return host.Finding{Status: host.Warn, Summary: "not set up", Run: fix}
	}
	missing, err := install.MissingClaude(data, plan.Claude)
	if err != nil {
		return broken("%s is not valid JSON", SettingsRel)
	}
	if len(missing) > 0 {
		return wrong(fix, missing, "%s missing in %s", host.Count(len(missing), "rule"), SettingsRel)
	}
	if moved := install.Misplaced(data, plan); len(moved) > 0 {
		f := wrong(fix, moved, "in %s, which is committed: %s from your user config", SettingsRel, host.Count(len(moved), "rule"))
		f.Advice = "to move them to " + LocalRel
		return f
	}
	level := install.LevelOf(data)
	shared, own := files(plan, level, data)
	if f, bad := stale(p.Root, shared, data, level, fix); bad {
		return f
	}
	if localNeeded(p.Root, plan) {
		local, err := host.ReadFile(p.Root, LocalRel)
		if err != nil {
			return broken("%v", err)
		}
		missing := plan.Local.Deny
		if local != nil {
			if missing, err = install.MissingClaude(local, plan.Local); err != nil {
				return broken("%s is not valid JSON", LocalRel)
			}
		}
		if len(missing) > 0 {
			return wrong(fix, missing, "%s from your user config missing in %s", host.Count(len(missing), "rule"), LocalRel)
		}
		if f, bad := stale(p.Root, own, local, level, fix); bad {
			return f
		}
	}
	summary := host.Count(len(plan.Claude.Deny), "rule")
	if n := len(plan.Local.Deny); n > 0 {
		summary += fmt.Sprintf(" and %d of your own", n)
	}
	if hooked {
		summary += ", hooks in place"
	}
	if level == install.Strict {
		summary += ", level strict, sandbox on"
	} else {
		summary += ", level default"
	}
	return host.Finding{Status: host.OK, Summary: summary}
}

// stale fails when a settings file still holds entries install wrote that
// the config no longer yields; run is the install that removes them.
func stale(root string, f file, data []byte, level install.Level, run string) (host.Finding, bool) {
	ledger, err := host.ReadFile(root, f.ledgerRel)
	if err != nil {
		return broken("%v", err), true
	}
	owned, ok, err := install.ReadLedger(ledger)
	if err != nil {
		return broken("%s is not valid JSON", f.under+f.ledgerRel), true
	}
	w := install.Want(f.want, level)
	if !ok {
		if owned, ok = bulkheadLedger(root, f.oldLedgerRel); !ok {
			owned = install.Adopt(data, w)
		}
	}
	old, err := install.Stale(data, owned, w, level)
	if err != nil {
		return broken("%s is not valid JSON", f.under+f.rel), true
	}
	if len(old) > 0 {
		return wrong(run, old, "no longer in the config: %s that cippus wrote into %s", host.Count(len(old), "rule"), f.under+f.rel), true
	}
	return host.Finding{}, false
}
