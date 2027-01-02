// Package codex is the Codex adapter: hook protocol, a permission profile in
// managed blocks of .codex/config.toml, and .codex/hooks.json.
package codex

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/core"
	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/install"
	"github.com/sorokin-vladimir/cippus/internal/native"
	"github.com/sorokin-vladimir/cippus/internal/rules"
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
func (Adapter) Committed() []string { return []string{ConfigRel, HooksRel} }

// SessionDir implements host.Adapter. Codex does not tell.
func (Adapter) SessionDir([]string) string { return "" }

// Aliases implements host.Adapter. Codex 0.179 writes a snapshot of the shell
// too, but its commands do not see the aliases in it.
func (Adapter) Aliases(string, []string) host.Aliases { return host.Aliases{} }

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
	config, err := host.ReadFile(p.Root, ConfigRel)
	if err != nil {
		return "", err
	}
	// A profile a predecessor left there is replaced in any case.
	replace := install.Predecessors(nil, config) != ""
	if o.Level == install.Default && !install.Sandboxed(user) && !replace {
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
		if err := host.Apply(p.Root, t.rel, t.rel, out, changed, o.DryRun, &report); err != nil {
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
	report.WriteString(reviewHooks)
	return report.String(), nil
}

const reviewHooks = "Codex asks you to review new or changed hooks before they run: open /hooks in Codex and trust the cippus hooks\n"

// SetUp implements host.Adapter.
func (Adapter) SetUp(p host.Project) bool {
	hooks, _ := host.ReadFile(p.Root, HooksRel)
	config, _ := host.ReadFile(p.Root, ConfigRel)
	return install.AnyHooks(hooks) || install.HasBlock(config)
}

// replaced names the programs cippus took the place of that the project still
// has.
func replaced(root string) string {
	hooks, _ := host.ReadFile(root, HooksRel)
	config, _ := host.ReadFile(root, ConfigRel)
	return install.Predecessors(hooks, config)
}

// FromBulkhead implements host.Adapter.
func (Adapter) FromBulkhead(p host.Project) bool {
	hooks, _ := host.ReadFile(p.Root, HooksRel)
	config, _ := host.ReadFile(p.Root, ConfigRel)
	return install.FromBulkhead(hooks, config)
}

// FromBulkheadForUser implements host.Adapter.
func (a Adapter) FromBulkheadForUser(home string) bool {
	data, _, err := a.userHooks(home)
	return err == nil && install.FromBulkhead(data, nil)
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
			lines = append(lines, "cippus: "+ConfigRel+" is not valid TOML; rules not checked")
		case !ok:
		case staleErr != nil:
			lines = append(lines, fmt.Sprintf("cippus: %s: %v", ConfigRel, staleErr))
		case len(needs) == 0:
		case !update:
			lines = append(lines, fmt.Sprintf("cippus: %s needs %s; run cippus install --host codex", ConfigRel, changes))
		default:
			out, _, err := install.Codex(data, plan)
			if err == nil {
				err = host.WriteFile(p.Root, ConfigRel, out)
			}
			if err != nil {
				lines = append(lines, fmt.Sprintf("cippus: could not update %s (%v); run cippus install --host codex", ConfigRel, err))
			} else {
				lines = append(lines, fmt.Sprintf("cippus updated %s: %s, from the next session; review and commit it", ConfigRel, changes))
			}
		}
	}
	if !install.HooksCurrent(hooks, "codex") {
		lines = append(lines, "cippus: "+HooksRel+" has outdated hooks; run cippus install --host codex, then trust them in /hooks")
	}
	return strings.Join(lines, " | ")
}

const (
	fix = "cippus install --host codex"
	// hooksNote: doctor cannot see whether the person did it.
	hooksNote = " once trusted in /hooks"
)

// Check implements host.Adapter. The profile and the hooks share a line while
// both are fine.
func (a Adapter) Check(p host.Project) []host.Finding {
	state := a.Hooks(p)
	profile, written := a.checkProfile(p, state)
	out := []host.Finding{profile}
	if profile.Status != host.OK || state != host.HooksCurrent {
		if f, ok := host.HooksFinding(state, a.Title(), hooksNote, fix); ok {
			out = append(out, f)
		}
	}
	if written {
		out = append(out, a.checkSandbox(p)...)
	}
	if old := replaced(p.Root); old != "" {
		out = append(out, host.Finding{Status: host.Warn, Check: host.CheckLegacy,
			Summary: old + " is still set up in .codex/; once it is replaced, trust the new hooks in /hooks", Run: fix})
	}
	for i := range out {
		out[i].Title = a.Title()
	}
	return out
}

// checkProfile compares the permission profile with the config. written is
// true when the project has a profile that can be read.
func (a Adapter) checkProfile(p host.Project, hooks host.HookState) (f host.Finding, written bool) {
	f = host.Finding{Status: host.Fail, Check: CheckCodex}
	plan := native.Build(p.Projection)
	data, err := host.ReadFile(p.Root, ConfigRel)
	if err != nil {
		f.Summary = err.Error()
		return f, false
	}
	if data == nil || !strings.Contains(string(data), "default_permissions = \"cippus\"") {
		f.Status, f.Run = host.Warn, fix
		switch {
		case !install.Sandboxed(a.userConfig()):
			f.Summary = "Codex runs without a sandbox for you, so read bans cannot apply"
			f.Advice, f.Run = "to switch this project to the sandbox", fix+" --strict"
		case hooks >= host.HooksOutdated:
			f.Summary = "no cippus profile in " + ConfigRel
		default:
			f.Summary = "not set up"
		}
		return f, false
	}
	missing, _, err := install.MissingCodex(data, plan)
	if err != nil {
		f.Summary = ConfigRel + " is not valid TOML"
		return f, false
	}
	stale, err := install.StaleCodex(data, plan)
	if err != nil {
		f.Summary = fmt.Sprintf("%s: %v", ConfigRel, err)
		return f, false
	}
	f.Run = fix
	switch {
	case len(missing) > 0:
		f.Summary, f.Items = fmt.Sprintf("%s missing in %s", host.Count(len(missing), "path"), ConfigRel), missing
	case install.OneBlock(data):
		f.Summary = "the cippus block in " + ConfigRel + " is in an old layout that takes in your own settings below it"
	case len(stale) > 0:
		f.Summary, f.Items = fmt.Sprintf("no longer in the config: %s of the cippus profile in %s", host.Count(len(stale), "path"), ConfigRel), stale
	default:
		f.Status, f.Run = host.OK, ""
		f.Summary = host.Count(len(plan.Codex), "path")
		if hooks == host.HooksCurrent {
			f.Summary += ", hooks in place" + hooksNote
		}
		// The project's own globs come first: the others are the same everywhere.
		f.Items = append(append([]string(nil), plan.ReadonlyGlobs...), plan.SkippedForCodex...)
		if len(f.Items) > 0 {
			f.Summary += fmt.Sprintf("; only the hook holds %d more", len(f.Items))
		}
	}
	return f, true
}

// checkSandbox tells whether the profile takes effect.
func (a Adapter) checkSandbox(p host.Project) []host.Finding {
	if !install.Trusted(a.userConfig(), host.RootVariants(p.Root)...) {
		return []host.Finding{{Status: host.Warn, Check: CheckCodexTrust,
			Summary: "this project is not trusted, so Codex ignores its " + ConfigRel + " and hooks",
			Advice:  "trust the project in Codex"}}
	}
	if a.probe == nil {
		return nil
	}
	return []host.Finding{a.probeFiles(p)}
}

// probeFiles tries to read every protected file of the project inside the
// Codex sandbox.
func (a Adapter) probeFiles(p host.Project) host.Finding {
	files, _, err := rules.Files(p.Root)
	if err != nil {
		return host.Finding{Status: host.Warn, Check: CheckCodexProbe, Summary: err.Error()}
	}
	var targets []string
	for _, rel := range files {
		if p.Protected != nil && p.Protected(filepath.Join(p.Root, rel)) {
			targets = append(targets, rel)
		}
	}
	if len(targets) == 0 {
		return host.Finding{Status: host.OK, Check: CheckCodexProbe, Summary: "no protected files to try in the sandbox"}
	}
	var readable []string
	for _, rel := range targets {
		ok, err := a.probe(p.Root, rel)
		if err != nil {
			return host.Finding{Status: host.Warn, Check: CheckCodexProbe, Summary: "could not run the Codex sandbox: " + err.Error()}
		}
		if ok {
			readable = append(readable, rel)
		}
	}
	if len(readable) > 0 {
		return host.Finding{Status: host.Fail, Check: CheckCodexProbe, Summary: "the sandbox lets " + host.Count(len(readable), "protected file") + " be read", Items: readable}
	}
	return host.Finding{Status: host.OK, Check: CheckCodexProbe, Summary: "the sandbox refused to show " + host.Count(len(targets), "protected file")}
}
