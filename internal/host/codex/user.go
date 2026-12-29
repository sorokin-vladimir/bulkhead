package codex

import (
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
)

const (
	userFix = "bulkhead install --user --host codex"
	// userHooksRel is the hooks file in the Codex home directory.
	userHooksRel = "hooks.json"
)

// userHooks reads the person's hooks file; shown is its name for messages.
func (a Adapter) userHooks(home string) (data []byte, shown string, err error) {
	shown = filepath.ToSlash(filepath.Join(a.home, userHooksRel))
	if rel, err := filepath.Rel(home, a.home); err == nil && filepath.IsLocal(rel) {
		shown = "~/" + filepath.ToSlash(rel) + "/" + userHooksRel
	}
	data, err = host.ReadFile(a.home, userHooksRel)
	return data, shown, err
}

// SetUpForUser implements host.Adapter.
func (a Adapter) SetUpForUser(home string) bool {
	data, _, err := a.userHooks(home)
	return err == nil && install.AnyHooks(data)
}

// InstallUser implements host.Adapter. It writes only hooks: a permission
// profile would change the sandbox of every project at once.
func (a Adapter) InstallUser(u host.User, dryRun bool) (string, error) {
	data, shown, err := a.userHooks(u.Home)
	if err != nil {
		return "", err
	}
	out, changed, err := install.CodexHooks(data)
	if err != nil {
		return "", err
	}
	var report strings.Builder
	if err := host.Apply(a.home, userHooksRel, shown, out, changed, dryRun, &report); err != nil {
		return "", err
	}
	report.WriteString("in Codex only the hooks protect at this level: a read ban of the sandbox needs bulkhead install in the project\n")
	report.WriteString(reviewHooks)
	return report.String(), nil
}

// SyncUser implements host.Adapter. Changed hooks run only after the person
// trusts them, so it writes nothing.
func (a Adapter) SyncUser(u host.User, _ bool) string {
	data, shown, err := a.userHooks(u.Home)
	if err != nil || !install.AnyHooks(data) || hooksCurrent(data) {
		return ""
	}
	return "bulkhead: " + shown + " has outdated hooks; run " + userFix + ", then trust them in /hooks"
}

func hooksCurrent(hooks []byte) bool {
	return install.HasHooks(hooks) && install.HooksCurrent(hooks, "codex")
}

// CheckUser implements host.Adapter.
func (a Adapter) CheckUser(u host.User) []host.Finding {
	data, shown, err := a.userHooks(u.Home)
	f := host.Finding{Status: host.OK, Check: CheckCodex, Title: a.Title(),
		Summary: "in your user settings, for every project: hooks in place" + hooksNote + "; only they protect at this level, not the sandbox"}
	switch {
	case err != nil:
		f.Status, f.Summary = host.Fail, err.Error()
	case !install.AnyHooks(data):
		f.Status, f.Summary, f.Run = host.Warn, "not set up", userFix
	case !install.HasHooks(data):
		f, _ = host.HooksFinding(host.HooksMissing, a.Title(), "", userFix)
		f.Summary += " in " + shown
	case !hooksCurrent(data):
		f, _ = host.HooksFinding(host.HooksOutdated, a.Title(), "", userFix)
		f.Summary += " in " + shown
	}
	out := []host.Finding{f}
	if install.HasLegacyHooks(data) {
		out = append(out, host.Finding{Status: host.Warn, Check: host.CheckLegacy, Title: a.Title(),
			Summary: "secret-guard hooks are still in " + shown + "; once they are replaced, trust the new ones in /hooks", Run: userFix})
	}
	return out
}
