package claude

import (
	"fmt"

	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
	"github.com/sorokin-vladimir/bulkhead/internal/native"
)

// Check implements host.Adapter.
func (Adapter) Check(p host.Project) []host.Finding {
	out := []host.Finding{check(p)}
	if data, err := host.ReadFile(p.Root, SettingsRel); err == nil && install.HasLegacyHooks(data) {
		out = append(out, host.Finding{Status: host.Warn, Check: host.CheckLegacy,
			Detail: "secret-guard hooks are still in " + SettingsRel + ": run bulkhead install --host claude to replace them"})
	}
	return out
}

func fail(format string, args ...any) host.Finding {
	return host.Finding{Status: host.Fail, Check: CheckClaude, Detail: fmt.Sprintf(format, args...)}
}

func check(p host.Project) host.Finding {
	plan := native.Build(p.Projection)
	data, err := host.ReadFile(p.Root, SettingsRel)
	if err != nil {
		return fail("%v", err)
	}
	if data == nil {
		return host.Finding{Status: host.Warn, Check: CheckClaude, Detail: "not set up: run bulkhead install --host claude"}
	}
	missing, err := install.MissingClaude(data, plan.Claude)
	if err != nil {
		return fail("%s is not valid JSON", SettingsRel)
	}
	if len(missing) > 0 {
		return fail("%d rules missing in %s (%s): run bulkhead install --host claude", len(missing), SettingsRel, host.List(missing))
	}
	if moved := install.Misplaced(data, plan); len(moved) > 0 {
		return fail("%d rules from your user config sit in %s, which is committed (%s): run bulkhead install --host claude to move them to %s",
			len(moved), SettingsRel, host.List(moved), LocalRel)
	}
	level := install.LevelOf(data)
	if f, bad := stale(p.Root, SettingsRel, LedgerRel, data, plan.Claude, level); bad {
		return f
	}
	if len(plan.Local.Deny) > 0 || host.Exists(p.Root, LocalLedgerRel) {
		local, err := host.ReadFile(p.Root, LocalRel)
		if err != nil {
			return fail("%v", err)
		}
		missing := plan.Local.Deny
		if local != nil {
			if missing, err = install.MissingClaude(local, plan.Local); err != nil {
				return fail("%s is not valid JSON", LocalRel)
			}
		}
		if len(missing) > 0 {
			return fail("%d rules from your user config missing in %s (%s): run bulkhead install --host claude", len(missing), LocalRel, host.List(missing))
		}
		if f, bad := stale(p.Root, LocalRel, LocalLedgerRel, local, plan.Local, level); bad {
			return f
		}
	}
	levelName := "default (permission rules; the sandbox is your choice)"
	if level == install.Strict {
		levelName = "strict (permission rules and the sandbox)"
	}
	detail := fmt.Sprintf("%d rules in %s, level: %s", len(plan.Claude.Deny), SettingsRel, levelName)
	if n := len(plan.Local.Deny); n > 0 {
		detail += fmt.Sprintf("; %d of your own in %s", n, LocalRel)
	}
	return host.Finding{Status: host.OK, Check: CheckClaude, Detail: detail}
}

// stale fails when a settings file still holds entries install wrote that
// the config no longer yields.
func stale(root, rel, ledgerRel string, data []byte, want native.Claude, level install.Level) (host.Finding, bool) {
	ledger, err := host.ReadFile(root, ledgerRel)
	if err != nil {
		return fail("%v", err), true
	}
	owned, ok, err := install.ReadLedger(ledger)
	if err != nil {
		return fail("%s is not valid JSON", ledgerRel), true
	}
	w := install.Want(want, level)
	if !ok {
		owned = install.Adopt(data, w)
	}
	old, err := install.Stale(data, owned, w, level)
	if err != nil {
		return fail("%s is not valid JSON", rel), true
	}
	if len(old) > 0 {
		return fail("%d rules in %s that bulkhead wrote are no longer in the config (%s): run bulkhead install --host claude", len(old), rel, host.List(old)), true
	}
	return host.Finding{}, false
}
