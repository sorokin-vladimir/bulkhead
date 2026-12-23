// Package doctor checks that the protection is in place and does what it says:
// each host's own rules match the current config, its hooks are there, the
// settings travel with the repository, and no secret sits where no rule
// reaches it. What a host needs is checked by its adapter.
package doctor

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Status of one check.
type Status = host.Status

// Statuses, from good to bad.
const (
	OK   = host.OK
	Warn = host.Warn
	Fail = host.Fail
)

// Finding is the result of one check.
type Finding = host.Finding

// Check names of the checks doctor runs itself.
const (
	CheckRules       = "rules"
	CheckConfig      = "config"
	CheckHooks       = "hooks"
	CheckCommitted   = "committed"
	CheckMasking     = "masking"
	CheckUncovered   = "uncovered"
	CheckEnvironment = "environment"
)

// Env is everything the checks read.
type Env struct {
	Root  string
	Home  string
	Set   *rules.Set
	Hosts []host.Adapter
	// Environ is the environment the agent would inherit, as KEY=VALUE.
	Environ []string
	// Tracked reports whether git tracks a path relative to Root; nil skips the check.
	Tracked func(rel string) bool
	// Ignored are the project config entries that had no effect.
	Ignored []config.Ignored
}

// Run performs every check.
func Run(e Env) []Finding {
	proj, err := modules.Engine(e.Set, "", modules.All).Project()
	if err != nil {
		return []Finding{{Status: Fail, Check: CheckRules, Detail: err.Error()}}
	}
	files, _, err := rules.Files(e.Root)
	if err != nil {
		return []Finding{{Status: Fail, Check: CheckRules, Detail: err.Error()}}
	}
	p := host.Project{
		Root:       e.Root,
		Projection: proj,
		Protected:  func(abs string) bool { _, ok := e.Set.Match(abs); return ok },
		Tracked:    e.Tracked,
	}
	var out []Finding
	if f, ok := ignored(e); ok {
		out = append(out, f)
	}
	out = append(out, legacyConfigs(e, p)...)
	for _, h := range e.Hosts {
		out = append(out, h.Check(p)...)
	}
	if f, ok := hooks(e, p); ok {
		out = append(out, f)
	}
	if f, ok := committed(e); ok {
		out = append(out, f)
	}
	if f, ok := unmasked(e); ok {
		out = append(out, f)
	}
	out = append(out, uncovered(e, files), environment(e))
	return out
}

// unmasked reports protected files that masking could not read: a value from
// one of them would reach the agent as it is.
func unmasked(e Env) (Finding, bool) {
	files, err := secrets.Unmasked(e.Set)
	if err != nil {
		return Finding{Status: Fail, Check: CheckMasking, Detail: err.Error()}, true
	}
	if len(files) == 0 {
		return Finding{}, false
	}
	return Finding{Status: Warn, Check: CheckMasking, Detail: "values not masked: " + host.List(files)}, true
}

// ignored reports project config entries that had no effect. A repository
// that tries to lift its own protection is worth a look, so it warns.
func ignored(e Env) (Finding, bool) {
	if len(e.Ignored) == 0 {
		return Finding{}, false
	}
	var parts []string
	for _, i := range e.Ignored {
		parts = append(parts, i.Key+" ("+i.Reason+")")
	}
	return Finding{Status: Warn, Check: CheckConfig, Detail: "ignored in " + filepath.Base(config.ProjectPath(e.Root)) + ": " + strings.Join(parts, ", ")}, true
}

// legacyConfigs reports secret-guard's configs, which bulkhead does not read:
// what install would move, and the rules that got lost on the way.
func legacyConfigs(e Env, p host.Project) []Finding {
	var out []Finding
	warn := func(detail string) { out = append(out, Finding{Status: Warn, Check: host.CheckLegacy, Detail: detail}) }
	look := func(old string, l config.Legacy, ok bool, err error, done string) {
		switch {
		case err != nil:
			warn(err.Error())
			return
		case !ok:
			return
		case l.Movable:
			warn(old + " is secret-guard's and bulkhead does not read it: run " + installCommand(e, p) + " to move its settings")
		case len(l.NotMoved) == 0 && done != "":
			warn(old + " is no longer read, " + done)
		}
		for _, line := range l.NotMoved {
			warn(old + " is no longer read: " + line)
		}
	}
	user, ok, err := config.LegacyUser(e.Home)
	// The user file may hold settings of other tools: nothing to remove.
	look(config.LegacyUserPath(e.Home), user, ok, err, "")
	project, ok, err := config.LegacyProject(e.Home, e.Root)
	look(filepath.Base(config.LegacyProjectPath(e.Root)), project, ok, err,
		".bulkhead.toml is: remove the old file once secret-guard is gone from this project")
	return out
}

// installCommand is an install command for a host this project uses, or for
// the first one there is.
func installCommand(e Env, p host.Project) string {
	if len(e.Hosts) == 0 {
		return "bulkhead install"
	}
	name := e.Hosts[0].Name()
	for _, h := range e.Hosts {
		if h.Hooks(p) != host.HooksAbsent {
			name = h.Name()
			break
		}
	}
	return "bulkhead install --host " + name
}

// hooks checks that each set-up host carries bulkhead's hooks: at the
// default level they are the main protection.
func hooks(e Env, p host.Project) (Finding, bool) {
	var present, missing, outdated []string
	for _, h := range e.Hosts {
		fix := h.Title() + " (run bulkhead install --host " + h.Name() + ")"
		switch h.Hooks(p) {
		case host.HooksAbsent:
			continue
		case host.HooksMissing:
			missing = append(missing, fix)
		case host.HooksOutdated:
			outdated = append(outdated, fix)
		}
		present = append(present, h.Title())
	}
	if len(missing) > 0 {
		return Finding{Status: Fail, Check: CheckHooks, Detail: "hooks missing for " + strings.Join(missing, ", ")}, true
	}
	if len(outdated) > 0 {
		return Finding{Status: Fail, Check: CheckHooks, Detail: "hooks are outdated: they may not fail closed or keep the rules current, for " +
			strings.Join(outdated, ", ")}, true
	}
	if len(present) == 0 {
		return Finding{}, false
	}
	detail := "hooks in place for " + strings.Join(present, ", ")
	if slices.Contains(present, "Codex") {
		detail += "; Codex runs them only after you trust them in /hooks"
	}
	return Finding{Status: OK, Check: CheckHooks, Detail: detail}, true
}

func committed(e Env) (Finding, bool) {
	if e.Tracked == nil {
		return Finding{}, false
	}
	var rels []string
	for _, h := range e.Hosts {
		rels = append(rels, h.Committed()...)
	}
	rels = append(rels, filepath.Base(config.ProjectPath(e.Root)))
	var present, untracked []string
	for _, rel := range rels {
		if _, err := os.Stat(filepath.Join(e.Root, rel)); err != nil {
			continue
		}
		present = append(present, rel)
		if !e.Tracked(rel) {
			untracked = append(untracked, rel)
		}
	}
	if len(present) == 0 {
		return Finding{}, false
	}
	if len(untracked) > 0 {
		return Finding{Status: Warn, Check: CheckCommitted, Detail: "not committed, so other clones and git worktrees do not get the protection: " + strings.Join(untracked, ", ")}, true
	}
	return Finding{Status: OK, Check: CheckCommitted, Detail: "settings are committed"}, true
}

var (
	secretFile = regexp.MustCompile(`(?i)(^\.env(\..+)?$|\.(pem|key|p12|pfx)$)`)
	secretWord = regexp.MustCompile(`(?i)(secret|credential|token|password)`)
	// Docs and source code are about secrets more often than they hold one.
	// Scripts stay out of the list: secrets.py and secrets.sh hold values.
	aboutSecrets = regexp.MustCompile(`(?i)\.(md|mdx|rst|adoc|go|rs|java|kt|swift|c|h|cc|cpp|hpp|cs|[cm]?[jt]s|[jt]sx|vue|svelte|s?css)$`)
	ownName      = regexp.MustCompile(`(?i)bulkhead`)
)

// looksSecret judges a file by its name. Files git ignores count too: that is
// where real secrets usually are.
func looksSecret(name string) bool {
	if secretFile.MatchString(name) {
		return true
	}
	return !aboutSecrets.MatchString(name) && secretWord.MatchString(ownName.ReplaceAllString(name, ""))
}

func uncovered(e Env, files []string) Finding {
	var found []string
	for _, rel := range files {
		if !looksSecret(filepath.Base(rel)) {
			continue
		}
		abs := filepath.Join(e.Root, rel)
		if _, ok := e.Set.Match(abs); ok || e.Set.Allowed(abs) {
			continue
		}
		found = append(found, rel)
	}
	if len(found) > 0 {
		return Finding{Status: Warn, Check: CheckUncovered, Detail: "look like secrets, but no rule protects them: " + host.List(found) + "; add them to protect in .bulkhead.toml"}
	}
	return Finding{Status: OK, Check: CheckUncovered, Detail: "no unprotected files that look like secrets"}
}

func environment(e Env) Finding {
	var names []string
	for _, kv := range e.Environ {
		name, _, _ := strings.Cut(kv, "=")
		if rules.SecretName.MatchString(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) > 0 {
		return Finding{Status: Warn, Check: CheckEnvironment, Detail: "an agent started from this shell inherits these variables, and env prints them: " +
			strings.Join(names, ", ") + "; the README shows how to keep them in the Keychain instead"}
	}
	return Finding{Status: OK, Check: CheckEnvironment, Detail: "no secret-looking environment variables"}
}
