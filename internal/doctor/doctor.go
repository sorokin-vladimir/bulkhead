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
	"strconv"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/config"
	"github.com/sorokin-vladimir/cippus/internal/files"
	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/modules"
	"github.com/sorokin-vladimir/cippus/internal/modules/secrets"
	"github.com/sorokin-vladimir/cippus/internal/rules"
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
	CheckHosts       = "hosts"
	CheckConfig      = "config"
	CheckCommands    = "commands"
	CheckHooks       = host.CheckHooks
	CheckCommitted   = "committed"
	CheckMasking     = "masking"
	CheckGuessed     = "guessed"
	CheckUncovered   = "uncovered"
	CheckEnvironment = "environment"
)

// Env is everything the checks read.
type Env struct {
	Root  string
	Home  string
	Set   *rules.Set
	Hosts []host.Adapter
	// User is what the hosts read about the person's own settings; nil skips
	// their check.
	User *host.User
	// Environ is the environment the agent would inherit, as KEY=VALUE.
	Environ []string
	// Tracked reports whether git tracks a path relative to Root; nil skips the check.
	Tracked func(rel string) bool
	// Ignored are the project config entries that had no effect.
	Ignored []config.Ignored
	// MaskDocs is the mask_docs setting.
	MaskDocs bool
	// Formats is the ignore_formats setting.
	Formats []string
	// DenyCommands and AskCommands count the rules about commands,
	// Destructive tells that the built-in list is on, and CommandsOff that the
	// person turned their module off.
	DenyCommands, AskCommands int
	Destructive               bool
	CommandsOff               bool
}

// Run performs every check. The findings come in the order of their groups.
func Run(e Env) []Finding {
	unread := func(err error) []Finding {
		return []Finding{{Status: Fail, Group: host.Settings, Check: CheckRules, Title: "rules", Summary: err.Error()}}
	}
	proj, err := modules.Engine(e.Set, "", modules.All).Project()
	if err != nil {
		return unread(err)
	}
	files, _, err := rules.Files(e.Root)
	if err != nil {
		return unread(err)
	}
	p := host.Project{
		Root:       e.Root,
		Projection: proj,
		Protected:  func(abs string) bool { _, ok := e.Set.Match(abs); return ok },
		Tracked:    e.Tracked,
	}
	out := hosts(e, p)
	if f, ok := ignored(e); ok {
		out = append(out, f)
	}
	if f, ok := formats(e); ok {
		out = append(out, f)
	}
	if f, ok := commands(e); ok {
		out = append(out, f)
	}
	out = append(out, bulkheadConfigs(e, p)...)
	out = append(out, legacyConfigs(e, p)...)
	if f, ok := committed(e); ok {
		out = append(out, f)
	}
	if f, ok := unmasked(e); ok {
		out = append(out, f)
	}
	if f, ok := guessed(e); ok {
		out = append(out, f)
	}
	return append(out, uncovered(e, files), environment(e))
}

// atHome tells whether the checks run in the home directory, whose host files
// are the person's own settings and not a project's.
func atHome(e Env) bool { return e.User != nil && host.SameFolder(e.Root, e.Home) }

// hosts checks the hosts the person uses and those set up in the project or
// for all projects. A host is not asked for where nobody has it, as install
// skips it too.
func hosts(e Env, p host.Project) []Finding {
	var out []Finding
	var names []string
	// Whoever has set up one host for all projects wants the others so too.
	userLevel := e.User != nil && slices.ContainsFunc(e.Hosts, func(h host.Adapter) bool { return h.SetUpForUser(e.Home) })
	for _, h := range e.Hosts {
		names = append(names, h.Name())
		inUse, everywhere := h.InUse(e.Home), e.User != nil && h.SetUpForUser(e.Home)
		if everywhere || atHome(e) && inUse || e.User != nil && h.FromBulkheadForUser(e.Home) {
			out = append(out, h.CheckUser(*e.User)...)
		}
		switch {
		case atHome(e):
		case h.FromBulkhead(p):
			out = append(out, h.Check(p)...)
		case everywhere && !h.SetUp(p):
			out = append(out, Finding{Status: OK, Check: CheckHooks, Title: h.Title(),
				Summary: "this project has no install of its own; the hooks from your user settings protect it for you, not for others who work on it"})
		case userLevel && inUse && !h.SetUp(p) && h.Hooks(p) == host.HooksAbsent:
			out = append(out, h.CheckUser(*e.User)...)
		case inUse || h.Hooks(p) != host.HooksAbsent:
			out = append(out, h.Check(p)...)
		}
	}
	if len(out) == 0 {
		return []Finding{{Status: Warn, Check: CheckHosts, Title: "hosts", Summary: "none found on this computer or set up in this project",
			Advice: "to set one up, name it (" + strings.Join(names, " or ") + ")", Run: "cippus install --host <name>"}}
	}
	return out
}

// unmasked reports protected files that masking could not read: a value from
// one of them would reach the agent as it is.
func unmasked(e Env) (Finding, bool) {
	f := Finding{Status: Warn, Group: host.Files, Check: CheckMasking, Title: "masking"}
	files, err := secrets.Unmasked(e.Set)
	if err != nil {
		f.Status, f.Summary = Fail, err.Error()
		return f, true
	}
	f.Summary, f.Items = "values not masked in "+host.Count(len(files), "protected file"), files
	return f, len(files) > 0
}

// guessed names the files whose values are found by guess: when something is
// masked that should not be, or the other way round, they are the first to
// look at.
func guessed(e Env) (Finding, bool) {
	files, values, err := secrets.Guessed(e.Set, e.MaskDocs)
	if err != nil || len(files) == 0 {
		// The masking check reports the error.
		return Finding{}, false
	}
	return Finding{Status: OK, Group: host.Files, Check: CheckGuessed, Title: "guessed",
		Summary: host.Count(len(files), "file") + " of unknown format, " + host.Count(values, "value") + " masked by guess", Items: files}, true
}

// ignored reports project config entries that had no effect. A repository
// that tries to lift its own protection is worth a look, so it warns.
func ignored(e Env) (Finding, bool) {
	if len(e.Ignored) == 0 {
		return Finding{}, false
	}
	entries, have := "1 entry", "has"
	if n := len(e.Ignored); n > 1 {
		entries, have = strconv.Itoa(n)+" entries", "have"
	}
	f := Finding{Status: Warn, Group: host.Settings, Check: CheckConfig, Title: "ignored",
		Summary: entries + " of " + filepath.Base(config.ProjectPath(e.Root)) + " " + have + " no effect"}
	same := !slices.ContainsFunc(e.Ignored, func(i config.Ignored) bool { return i.Reason != e.Ignored[0].Reason })
	if same {
		f.Summary += ": " + e.Ignored[0].Reason
	}
	for _, i := range e.Ignored {
		if same {
			f.Items = append(f.Items, i.Key)
		} else {
			f.Items = append(f.Items, i.Key+" ("+i.Reason+")")
		}
	}
	return f, true
}

// formats reports names in ignore_formats that no format has: a typo there
// changes nothing, so the person would look for the reason elsewhere.
func formats(e Env) (Finding, bool) {
	f := Finding{Status: Warn, Group: host.Settings, Check: CheckConfig, Title: "ignore_formats",
		Advice: "use the name a stub shows, as in [REDACTED:FORMAT:name]"}
	known := secrets.FormatNames()
	for _, name := range e.Formats {
		if !slices.Contains(known, name) {
			f.Items = append(f.Items, name)
		}
	}
	f.Summary = "no format is called this"
	return f, len(f.Items) > 0
}

// commands counts the rules about commands. A host that runs them with shell
// aliases cippus cannot read lets an alias past them, so it is named.
func commands(e Env) (Finding, bool) {
	own := e.DenyCommands+e.AskCommands > 0
	var says []string
	if own {
		asks := " ask first"
		if e.AskCommands == 1 {
			asks = " asks first"
		}
		says = append(says, strconv.Itoa(e.DenyCommands)+" banned", strconv.Itoa(e.AskCommands)+asks)
	}
	if e.Destructive {
		says = append(says, "deleting for good asks first")
	}
	if len(says) == 0 {
		return Finding{}, false
	}
	f := Finding{Status: OK, Group: host.Settings, Check: CheckCommands, Title: "commands", Summary: strings.Join(says, ", ")}
	if e.CommandsOff {
		f.Status = Warn
		f.Summary += ", but the module is turned off in your user config"
		return f, true
	}
	if !own {
		return f, true
	}
	for _, h := range e.Hosts {
		if a := h.Aliases(e.Home, e.Environ); a.Find != nil && h.InUse(e.Home) && !a.Readable() {
			f.Status = Warn
			f.Advice = "no shell aliases of " + h.Title() + " could be read, so an alias such as gp for git push gets past the rules there; " +
				"it writes them down when a session starts"
		}
	}
	return f, true
}

// bulkheadConfigs reports the configs from the time cippus was called
// bulkhead: one that still counts, and one that looks as if it did.
func bulkheadConfigs(e Env, p host.Project) []Finding {
	var out []Finding
	look := func(o config.Old, ok bool, shown, done string) {
		if !ok {
			return
		}
		f := Finding{Status: Warn, Group: host.Settings, Check: host.CheckLegacy, Title: "bulkhead",
			Summary: shown + " is no longer read", Advice: done}
		if o.Read {
			f.Summary, f.Advice, f.Run = shown+" still counts, under the old name of cippus", "to move it", installCommand(e, p)
		}
		out = append(out, f)
	}
	user, ok := config.OldUser(e.Home)
	look(user, ok, files.Tilde(e.Home, user.Path), "remove it once no project runs bulkhead any more")
	project, ok := config.OldProject(e.Root)
	look(project, ok, filepath.Base(project.Path), "remove it")
	return out
}

// legacyConfigs reports secret-guard's configs, which cippus does not read:
// what install would move, and the rules that got lost on the way.
func legacyConfigs(e Env, p host.Project) []Finding {
	var out []Finding
	warn := func(f Finding) {
		f.Status, f.Group, f.Check, f.Title = Warn, host.Settings, host.CheckLegacy, "secret-guard"
		out = append(out, f)
	}
	look := func(old string, l config.Legacy, ok bool, err error, done string) {
		switch {
		case err != nil:
			warn(Finding{Summary: err.Error()})
			return
		case !ok:
			return
		case l.Movable:
			warn(Finding{Summary: old + " is secret-guard's, cippus does not read it", Advice: "to move its settings", Run: installCommand(e, p)})
		case len(l.NotMoved) == 0 && done != "":
			warn(Finding{Summary: old + " is no longer read", Advice: done})
		}
		for _, n := range l.NotMoved {
			warn(Finding{Summary: old + " is no longer read: " + n.Why, Items: []string{n.What}, Advice: n.Advice, Run: n.Line})
		}
	}
	user, ok, err := config.LegacyUser(e.Home)
	// The user file may hold settings of other tools: nothing to remove.
	look(config.LegacyUserPath(e.Home), user, ok, err, "")
	project, ok, err := config.LegacyProject(e.Home, e.Root)
	look(filepath.Base(config.LegacyProjectPath(e.Root)), project, ok, err,
		"remove the old file once secret-guard is gone from this project")
	return out
}

// installCommand is an install command for a host this project uses, or for
// the first one there is.
func installCommand(e Env, p host.Project) string {
	if len(e.Hosts) == 0 {
		return "cippus install"
	}
	name := e.Hosts[0].Name()
	for _, h := range e.Hosts {
		if h.Hooks(p) != host.HooksAbsent {
			name = h.Name()
			break
		}
	}
	return "cippus install --host " + name
}

func committed(e Env) (Finding, bool) {
	if e.Tracked == nil || atHome(e) {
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
	f := Finding{Status: OK, Group: host.Settings, Check: CheckCommitted, Title: "committed", Summary: "settings are committed"}
	if n := len(untracked); n > 0 {
		f.Status, f.Items, f.Advice = Warn, untracked, "commit "+them(n)
		f.Summary = host.Count(n, "file") + " not committed, so other clones and worktrees do not get the protection"
	}
	return f, true
}

func them(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

var (
	secretFile = regexp.MustCompile(`(?i)(^\.env(\..+)?$|\.(pem|key|p12|pfx)$)`)
	secretWord = regexp.MustCompile(`(?i)(secret|credential|token|password)`)
	// Docs and source code are about secrets more often than they hold one.
	// Scripts stay out of the list: secrets.py and secrets.sh hold values.
	aboutSecrets = regexp.MustCompile(`(?i)\.(md|mdx|rst|adoc|go|rs|java|kt|swift|c|h|cc|cpp|hpp|cs|[cm]?[jt]s|[jt]sx|vue|svelte|s?css)$`)
	ownName      = regexp.MustCompile(`(?i)cippus`)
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
	f := Finding{Status: OK, Group: host.Files, Check: CheckUncovered, Title: "uncovered", Summary: "no unprotected files that look like secrets"}
	if n := len(found); n > 0 {
		f.Status, f.Items, f.Run = Warn, found, "cippus protect <path>"
		f.Summary = host.Count(n, "file") + " " + likeSecrets(n) + ", no rule protects " + them(n)
	}
	return f
}

func likeSecrets(n int) string {
	if n == 1 {
		return "looks like a secret"
	}
	return "look like secrets"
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
	f := Finding{Status: OK, Group: host.Environment, Check: CheckEnvironment, Title: "variables", Summary: "none looks like a secret"}
	if n := len(names); n > 0 {
		f.Status, f.Items = Warn, names
		f.Summary = strconv.Itoa(n) + " " + likeSecrets(n) + ", the agent inherits " + them(n)
		f.Advice = "keep " + them(n) + " in the Keychain, cippus docs links how"
	}
	return f
}
