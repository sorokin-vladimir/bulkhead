package claude

import (
	"fmt"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/install"
	"github.com/sorokin-vladimir/cippus/internal/native"
)

const (
	userFix = "cippus install --user --host claude"
	// tilde stands before the files of the person's own settings, which have
	// the same names as a project's.
	tilde    = "~/"
	userFile = tilde + SettingsRel
)

// userSettings is the settings file for all of the person's projects. The
// sandbox in it is theirs, so the level is always the default.
func userSettings(u host.User) file {
	plan := native.BuildUser(u.Projection)
	return file{tilde, SettingsRel, LedgerRel, bulkheadLedgerRel,
		func(d []byte) ([]byte, bool, error) { return install.Claude(d, plan, install.Default) }, plan.Claude,
		install.Adopt}
}

// SetUpForUser implements host.Adapter.
func (Adapter) SetUpForUser(home string) bool {
	data, err := host.ReadFile(home, SettingsRel)
	return err == nil && install.AnyHooks(data) || host.Exists(home, LedgerRel)
}

// InstallUser implements host.Adapter.
func (Adapter) InstallUser(u host.User, dryRun bool) (string, error) {
	// Claude Code reads its settings from there, and cippus does not guard it.
	if dir := variable(u.Environ, "CLAUDE_CONFIG_DIR"); dir != "" && !host.SameFolder(dir, u.Home+"/.claude") {
		return "", fmt.Errorf("CLAUDE_CONFIG_DIR is %s, and only ~/.claude is supported", dir)
	}
	var report strings.Builder
	if err := apply(u.Home, userSettings(u), install.Default, dryRun, &report); err != nil {
		return "", err
	}
	return report.String(), nil
}

// SyncUser implements host.Adapter.
func (Adapter) SyncUser(u host.User, update bool) string {
	data, err := host.ReadFile(u.Home, SettingsRel)
	if err != nil {
		return "cippus: cannot read " + userFile + ": " + err.Error()
	}
	if data == nil || !install.AnyHooks(data) {
		return ""
	}
	f := userSettings(u)
	missing, err := install.MissingClaude(data, f.want)
	if err != nil {
		return "cippus: " + userFile + " is not valid JSON; rules not checked"
	}
	r, err := reconcile(u.Home, f, install.Default)
	if err != nil {
		return "cippus: " + err.Error() + "; rules not checked"
	}
	needs := host.Changes(len(missing), "rule", 0, r.removed, !hooksCurrent(data))
	switch {
	case needs == "":
		return ""
	case !update:
		return "cippus: " + userFile + " needs " + needs + "; run " + userFix
	}
	if err := write(u.Home, f, r); err != nil {
		return fmt.Sprintf("cippus: could not update %s (%v); run %s", userFile, err, userFix)
	}
	return "cippus updated " + userFile + " (" + needs + ")"
}

func hooksCurrent(settings []byte) bool {
	return install.HasHooks(settings) && install.HooksCurrent(settings, "claude")
}

// CheckUser implements host.Adapter.
func (a Adapter) CheckUser(u host.User) []host.Finding {
	rules := a.checkUserRules(u)
	rules.Check, rules.Title = CheckClaude, a.Title()
	out := []host.Finding{rules}
	data, err := host.ReadFile(u.Home, SettingsRel)
	if old := install.Predecessors(data, nil); err == nil && old != "" {
		out = append(out, host.Finding{Status: host.Warn, Check: host.CheckLegacy, Title: a.Title(),
			Summary: old + " hooks are still in " + userFile, Run: userFix})
	}
	if err != nil || !a.SetUpForUser(u.Home) {
		return out
	}
	state := host.HooksMissing
	if install.HasHooks(data) {
		state = host.HooksOutdated
		if hooksCurrent(data) {
			state = host.HooksCurrent
		}
	}
	if rules.Status != host.OK || state != host.HooksCurrent {
		f, _ := host.HooksFinding(state, a.Title(), "", userFix)
		f.Summary += " in " + userFile
		out = append(out, f)
	}
	return out
}

func (a Adapter) checkUserRules(u host.User) host.Finding {
	if !a.SetUpForUser(u.Home) {
		return host.Finding{Status: host.Warn, Summary: "not set up", Run: userFix}
	}
	f := userSettings(u)
	data, err := host.ReadFile(u.Home, SettingsRel)
	if err != nil {
		return broken("%v", err)
	}
	if data == nil {
		return wrong(userFix, f.want.Deny, "%s is gone", userFile)
	}
	missing, err := install.MissingClaude(data, f.want)
	if err != nil {
		return broken("%s is not valid JSON", userFile)
	}
	if len(missing) > 0 {
		return wrong(userFix, missing, "%s missing in %s", host.Count(len(missing), "rule"), userFile)
	}
	if f, bad := stale(u.Home, f, data, install.Default, userFix); bad {
		return f
	}
	out := host.Finding{Status: host.OK, Items: u.Projection.HookOnly,
		Summary: "in your user settings, for every project: " + host.Count(len(f.want.Deny), "rule")}
	if hooksCurrent(data) {
		out.Summary += ", hooks in place"
	}
	if n := len(out.Items); n > 0 {
		out.Summary += fmt.Sprintf("; only the hook holds %d more", n)
	}
	return out
}
