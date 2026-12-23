// Package codex is the Codex adapter: hook protocol, a permission profile in
// managed blocks of .codex/config.toml, and .codex/hooks.json.
package codex

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
	"github.com/sorokin-vladimir/bulkhead/internal/native"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Files of a project, relative to its root.
const (
	ConfigRel = ".codex/config.toml"
	HooksRel  = ".codex/hooks.json"
)

// Check names in doctor.
const (
	CheckCodex      = "codex"
	CheckCodexTrust = "codex-trust"
	CheckCodexProbe = "codex-probe"
)

// Adapter is the Codex adapter.
type Adapter struct {
	host.Host
	// home is the Codex home directory, which holds the person's config.
	home string
	// probe tries to read a file inside the Codex sandbox; nil skips it.
	probe func(root, rel string) (bool, error)
}

// New returns the Codex adapter for the Codex home directory home. probe
// may be nil.
func New(home string, probe func(root, rel string) (bool, error)) Adapter {
	return Adapter{Host: host.Codex, home: home, probe: probe}
}

// WithAskFallback returns the adapter with ask turned into v.
func (a Adapter) WithAskFallback(v core.Verdict) Adapter {
	a.Host = a.Host.WithAskFallback(v)
	return a
}

// Title implements host.Adapter.
func (Adapter) Title() string { return "Codex" }

// InUse implements host.Adapter. CODEX_HOME may lie outside home.
func (a Adapter) InUse(string) bool { return host.Exists(a.home, "") }

// Committed implements host.Adapter.
func (Adapter) Committed() []string { return []string{ConfigRel} }

// SessionDir implements host.Adapter. Codex does not tell.
func (Adapter) SessionDir([]string) string { return "" }

// Begin implements host.Adapter. Codex needs nothing set up that is known.
func (Adapter) Begin([]string, bool) error { return nil }

func (a Adapter) userConfig() []byte {
	data, _ := os.ReadFile(filepath.Join(a.home, "config.toml"))
	return data
}

// Install implements host.Adapter.
func (a Adapter) Install(p host.Project, o host.Options) (string, error) {
	plan := native.Build(p.Projection)
	var report strings.Builder
	user := a.userConfig()
	type target struct {
		rel   string
		merge func([]byte) ([]byte, bool, error)
	}
	var targets []target
	if o.Level == install.Default && !install.Sandboxed(user) {
		report.WriteString("Codex runs without a sandbox for you, so the read ban is skipped and your mode stays as it is; hooks still protect. Use --strict to switch this project to the sandbox\n")
	} else {
		targets = append(targets, target{ConfigRel, func(d []byte) ([]byte, bool, error) { return install.Codex(d, plan) }})
	}
	targets = append(targets, target{HooksRel, install.CodexHooks})
	for _, t := range targets {
		data, err := host.ReadFile(p.Root, t.rel)
		if err != nil {
			return "", err
		}
		out, changed, err := t.merge(data)
		if err != nil {
			return "", fmt.Errorf("%s: %w", t.rel, err)
		}
		if err := host.Apply(p.Root, t.rel, out, changed, o.DryRun, &report); err != nil {
			return "", err
		}
	}
	if len(plan.SkippedForCodex) > 0 {
		fmt.Fprintf(&report, "left out of the project profile, which is committed and must hold neither absolute paths nor your own rules; the hook holds them: %s\n",
			strings.Join(plan.SkippedForCodex, ", "))
	}
	if len(plan.ReadonlyGlobs) > 0 {
		fmt.Fprintf(&report, "read-only globs left out of the project profile, since Codex takes read access only for an exact path or a whole folder; the hook holds them: %s\n",
			strings.Join(plan.ReadonlyGlobs, ", "))
	}
	if !install.Trusted(user, host.RootVariants(p.Root)...) {
		report.WriteString("this project is not trusted in Codex: until it is, Codex ignores the project's .codex/config.toml and hooks, and only your global settings apply\n")
	}
	report.WriteString("Codex asks you to review new or changed hooks before they run: open /hooks in Codex and trust the bulkhead hooks\n")
	return report.String(), nil
}

// Hooks implements host.Adapter. A profile without hooks counts as set up
// with the hooks missing.
func (Adapter) Hooks(p host.Project) host.HookState {
	data, err := host.ReadFile(p.Root, HooksRel)
	switch {
	case err != nil || data == nil:
		if host.Exists(p.Root, ConfigRel) {
			return host.HooksMissing
		}
		return host.HooksAbsent
	case !install.HasHooks(data):
		return host.HooksMissing
	case !install.HooksCurrent(data, "codex"):
		return host.HooksOutdated
	}
	return host.HooksCurrent
}

// Sync implements host.Adapter. It rewrites only the profile in
// .codex/config.toml: a changed hook in .codex/hooks.json runs only after
// the person trusts it in /hooks, so that change is theirs to make.
func (a Adapter) Sync(p host.Project, update bool) string {
	hooks, err := host.ReadFile(p.Root, HooksRel)
	if err != nil || hooks == nil || !install.HasHooks(hooks) {
		return ""
	}
	plan := native.Build(p.Projection)
	var lines []string
	if data, err := host.ReadFile(p.Root, ConfigRel); err == nil && data != nil {
		missing, ok, err := install.MissingCodex(data, plan)
		stale, staleErr := install.StaleCodex(data, plan)
		var needs []string
		if paths := host.Changes(len(missing), "path", 0, len(stale), false); paths != "" {
			needs = append(needs, paths)
		}
		if install.OneBlock(data) {
			needs = append(needs, "a new layout")
		}
		changes := strings.Join(needs, " and ")
		switch {
		case err != nil:
			lines = append(lines, "bulkhead: "+ConfigRel+" is not valid TOML; rules not checked")
		case !ok:
		case staleErr != nil:
			lines = append(lines, fmt.Sprintf("bulkhead: %s: %v", ConfigRel, staleErr))
		case len(needs) == 0:
		case !update:
			lines = append(lines, fmt.Sprintf("bulkhead: %s needs %s; run bulkhead install --host codex", ConfigRel, changes))
		default:
			out, _, err := install.Codex(data, plan)
			if err == nil {
				err = host.WriteFile(p.Root, ConfigRel, out)
			}
			if err != nil {
				lines = append(lines, fmt.Sprintf("bulkhead: could not update %s (%v); run bulkhead install --host codex", ConfigRel, err))
			} else {
				lines = append(lines, fmt.Sprintf("bulkhead updated %s: %s, from the next session; review and commit it", ConfigRel, changes))
			}
		}
	}
	if !install.HooksCurrent(hooks, "codex") {
		lines = append(lines, "bulkhead: "+HooksRel+" has outdated hooks; run bulkhead install --host codex, then trust them in /hooks")
	}
	return strings.Join(lines, " | ")
}

// Check implements host.Adapter.
func (a Adapter) Check(p host.Project) []host.Finding {
	out := a.check(p)
	hooks, _ := host.ReadFile(p.Root, HooksRel)
	config, _ := host.ReadFile(p.Root, ConfigRel)
	if install.HasLegacyHooks(hooks) || install.HasLegacyBlock(config) {
		out = append(out, host.Finding{Status: host.Warn, Check: host.CheckLegacy,
			Detail: "secret-guard is still set up in .codex/: run bulkhead install --host codex to replace it, then trust the new hooks in /hooks"})
	}
	return out
}

func (a Adapter) check(p host.Project) []host.Finding {
	plan := native.Build(p.Projection)
	user := a.userConfig()
	data, err := host.ReadFile(p.Root, ConfigRel)
	if err != nil {
		return []host.Finding{{Status: host.Fail, Check: CheckCodex, Detail: err.Error()}}
	}
	if data == nil || !strings.Contains(string(data), "default_permissions = \"bulkhead\"") {
		if !install.Sandboxed(user) {
			return []host.Finding{{Status: host.Warn, Check: CheckCodex, Detail: "Codex runs without a sandbox for you, so read bans cannot apply; bulkhead install --host codex --strict switches this project to the sandbox"}}
		}
		return []host.Finding{{Status: host.Warn, Check: CheckCodex, Detail: "not set up: run bulkhead install --host codex"}}
	}
	missing, _, err := install.MissingCodex(data, plan)
	if err != nil {
		return []host.Finding{{Status: host.Fail, Check: CheckCodex, Detail: ConfigRel + " is not valid TOML"}}
	}
	stale, err := install.StaleCodex(data, plan)
	if err != nil {
		return []host.Finding{{Status: host.Fail, Check: CheckCodex, Detail: fmt.Sprintf("%s: %v", ConfigRel, err)}}
	}
	var out []host.Finding
	switch {
	case len(missing) > 0:
		out = append(out, host.Finding{Status: host.Fail, Check: CheckCodex, Detail: fmt.Sprintf("%d paths missing in %s (%s): run bulkhead install --host codex",
			len(missing), ConfigRel, host.List(missing))})
	case install.OneBlock(data):
		out = append(out, host.Finding{Status: host.Fail, Check: CheckCodex, Detail: fmt.Sprintf("the bulkhead block in %s is in an old layout that takes in your own settings below it: run bulkhead install --host codex",
			ConfigRel)})
	case len(stale) > 0:
		out = append(out, host.Finding{Status: host.Fail, Check: CheckCodex, Detail: fmt.Sprintf("%d paths in the bulkhead profile of %s are no longer in the config (%s): run bulkhead install --host codex",
			len(stale), ConfigRel, host.List(stale))})
	default:
		msg := fmt.Sprintf("%d paths in the bulkhead profile of %s", len(plan.Codex), ConfigRel)
		if len(plan.SkippedForCodex) > 0 {
			msg += "; outside the project, only the hook holds " + host.List(plan.SkippedForCodex)
		}
		if len(plan.ReadonlyGlobs) > 0 {
			msg += "; read-only globs only the hook holds: " + host.List(plan.ReadonlyGlobs)
		}
		out = append(out, host.Finding{Status: host.OK, Check: CheckCodex, Detail: msg})
	}
	if !install.Trusted(user, host.RootVariants(p.Root)...) {
		return append(out, host.Finding{Status: host.Warn, Check: CheckCodexTrust, Detail: "this project is not trusted in Codex: until it is, Codex ignores the project's .codex/config.toml and only your global settings apply"})
	}
	out = append(out, host.Finding{Status: host.OK, Check: CheckCodexTrust, Detail: "Codex trusts this project and reads its .codex/config.toml"})
	if a.probe != nil {
		out = append(out, a.probeFiles(p))
	}
	return out
}

// probeFiles tries to read every protected file of the project inside the
// Codex sandbox.
func (a Adapter) probeFiles(p host.Project) host.Finding {
	files, _, err := rules.Files(p.Root)
	if err != nil {
		return host.Finding{Status: host.Warn, Check: CheckCodexProbe, Detail: err.Error()}
	}
	var targets []string
	for _, rel := range files {
		if p.Protected != nil && p.Protected(filepath.Join(p.Root, rel)) {
			targets = append(targets, rel)
		}
	}
	if len(targets) == 0 {
		return host.Finding{Status: host.OK, Check: CheckCodexProbe, Detail: "no protected files in the project to try"}
	}
	var readable []string
	for _, rel := range targets {
		ok, err := a.probe(p.Root, rel)
		if err != nil {
			return host.Finding{Status: host.Warn, Check: CheckCodexProbe, Detail: "could not run the Codex sandbox: " + err.Error()}
		}
		if ok {
			readable = append(readable, rel)
		}
	}
	if len(readable) > 0 {
		return host.Finding{Status: host.Fail, Check: CheckCodexProbe, Detail: "readable inside the Codex sandbox: " + host.List(readable)}
	}
	return host.Finding{Status: host.OK, Check: CheckCodexProbe, Detail: fmt.Sprintf("the Codex sandbox refused to read every protected file in the project (%d)", len(targets))}
}
