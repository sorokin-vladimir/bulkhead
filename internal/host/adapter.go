package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/core"
	"github.com/sorokin-vladimir/cippus/internal/files"
	"github.com/sorokin-vladimir/cippus/internal/install"
)

// Protocol is a host's hook protocol: Host implements it.
type Protocol interface {
	Name() string
	// Parse reads the event a hook gets on stdin.
	Parse(input []byte) (Event, error)
	// Nothing is the output of a hook that has nothing to say.
	Nothing() []byte
	// Message is the output of a session start with lines only the person
	// sees, where the host can show such.
	Message(lines []string) ([]byte, error)
	// HoldBack is the output that keeps a message from the agent and tells
	// the person why.
	HoldBack(reason string) ([]byte, error)
	// Refuse is the output for a hook that failed with err, or nil where the
	// host takes exit code 2 for a refusal. event may be unknown.
	Refuse(event string, err error) []byte
	Action(ev Event, env []string) core.Action
	Pre(d core.Decision) ([]byte, error)
	Post(out any, changed bool) ([]byte, error)
	Withhold(out any) ([]byte, error)
	Sent(v core.Verdict) core.Verdict
}

// Adapter is everything cippus knows about one host. Adding a host means
// writing an adapter and listing it; modules and the core stay as they are.
type Adapter interface {
	Protocol
	// Title is the host's name for people.
	Title() string
	// InUse tells whether the person with this home directory runs the host,
	// going by the folder it keeps there. The program itself may be out of
	// sight: an editor extension brings its own.
	InUse(home string) bool
	// Install writes the projection into the project's host files and
	// reports what it did.
	Install(p Project, o Options) (string, error)
	// Sync brings the host files of a set-up project up to date when a
	// session starts, when write is true, or tells what to run. It returns
	// one line for the person, or nothing.
	Sync(p Project, write bool) string
	// SessionDir is the directory the session started in, from the hook's
	// environment, or nothing when the host does not tell.
	SessionDir(environ []string) string
	// Aliases are the shell aliases the agent's commands may use.
	Aliases(home string, environ []string) Aliases
	// Begin sets up a session of the host. With maskFailed it makes sure the
	// output of failed commands gets masked too, where the host needs that.
	Begin(environ []string, maskFailed bool) error
	// Check is what doctor reports about this host.
	Check(p Project) []Finding
	// Hooks tells whether the project has this host's hooks.
	Hooks(p Project) HookState
	// Committed lists the host files, relative to the root, that the team
	// should commit.
	Committed() []string

	// SetUpForUser tells whether install --user set the host up for the
	// person with this home directory.
	SetUpForUser(home string) bool
	// InstallUser writes hooks, and the rules that hold in every folder, into
	// the person's own host settings and reports what it did.
	InstallUser(u User, dryRun bool) (string, error)
	// SyncUser is Sync for the person's own host settings.
	SyncUser(u User, write bool) string
	// CheckUser is Check for the person's own host settings.
	CheckUser(u User) []Finding
	// SetUp tells whether install left anything in the project. Unlike Hooks
	// it does not count host files that have nothing of cippus's.
	SetUp(p Project) bool
	// FromBulkhead tells whether the project, and FromBulkheadForUser whether
	// the person's own host settings, were set up by bulkhead, as cippus was
	// called up to 0.6.3, and not moved yet.
	FromBulkhead(p Project) bool
	FromBulkheadForUser(home string) bool

	// Remove lists the edits that take cippus out of the project at root,
	// and RemoveUser those for the person's own host settings. Neither makes
	// them.
	Remove(root string) ([]Edit, error)
	RemoveUser(home string) ([]Edit, error)
}

// Aliases are the aliases of the shell a host runs commands in.
type Aliases struct {
	// Find gives the text of one; nil when the host runs commands without
	// any.
	Find func(name string) (string, bool)
	// Readable tells whether the place the host keeps them in was found.
	Readable func() bool
}

// Edit is a change of one host file that nobody has made yet.
type Edit struct {
	Path string
	// Before and After are the texts of the file. One with nothing left in it
	// goes.
	Before, After string
	// Own says that the file is cippus's alone, so it goes whatever it holds.
	Own bool
}

// User is what an adapter reads about the person's own host settings, which
// hold in all of their projects.
type User struct {
	Home string
	// Projection holds only rules that mean the same in every folder.
	Projection core.Projection
	Environ    []string
}

// Project is what an adapter reads about one project.
type Project struct {
	Root       string
	Projection core.Projection
	// Protected reports whether a rule bans reading the absolute path.
	Protected func(abs string) bool
	// Tracked reports whether git tracks a path relative to Root; nil
	// outside a repository.
	Tracked func(rel string) bool
}

// Options are the install flags that apply to every host.
type Options struct {
	Level  install.Level
	DryRun bool
}

// HookState is how a project's host files stand with cippus's hooks.
type HookState int

// Hook states.
const (
	// HooksAbsent: the host is not set up in the project.
	HooksAbsent HookState = iota
	// HooksMissing: the host is set up but cippus's hooks are not there.
	HooksMissing
	// HooksOutdated: the hooks run another command than this version installs.
	HooksOutdated
	// HooksCurrent: the hooks are in place and current.
	HooksCurrent
)

// Status of one doctor check.
type Status int

// Statuses, from good to bad.
const (
	OK Status = iota
	Warn
	Fail
)

func (s Status) String() string {
	return [...]string{"ok", "warn", "fail"}[s]
}

// Names of the doctor checks every host has.
const (
	// CheckLegacy: bulkhead or secret-guard, which cippus replaces, is still
	// set up.
	CheckLegacy = "legacy"
	// CheckHooks: cippus's hooks are in place and current.
	CheckHooks = "hooks"
)

// Group is what part of the setup a doctor check looks at.
type Group int

// Groups, in the order doctor shows them.
const (
	Hosts Group = iota
	Settings
	Files
	Environment
)

func (g Group) String() string {
	return [...]string{"Hosts", "Config", "Files", "Environment"}[g]
}

// Finding is the result of one doctor check. Its parts stay apart, so that
// whoever shows it decides on the layout.
type Finding struct {
	Status Status
	Group  Group
	// Check names the check, Title what it is about: a host or a subject.
	Check string
	Title string
	// Summary is what was found.
	Summary string
	// Items are the files, rules or names the summary speaks of, all of them.
	Items []string
	// Advice is what to do in words, Run a command or a line to copy. Both
	// are empty when there is nothing to do.
	Advice string
	Run    string
}

// HooksFinding is how a host stands with cippus's hooks; ok is false for a
// host that is not set up. note is what the host still needs for the hooks to
// run, and fix the command that sets them up.
func HooksFinding(state HookState, title, note, fix string) (f Finding, ok bool) {
	f = Finding{Status: Fail, Check: CheckHooks, Title: title, Run: fix}
	switch state {
	case HooksMissing:
		f.Summary = "hooks are missing"
	case HooksOutdated:
		f.Summary = "hooks are outdated: they may not fail closed or keep the rules current"
	case HooksCurrent:
		f.Status, f.Summary, f.Run = OK, "hooks in place"+note, ""
	default:
		return Finding{}, false
	}
	return f, true
}

// Changes names what a host file lacks or holds too much of: "3 new rules",
// "1 rule moved out", "2 old rules", "updated hooks".
func Changes(added int, noun string, moved, removed int, hooks bool) string {
	var parts []string
	if added > 0 {
		parts = append(parts, Count(added, "new "+noun))
	}
	if moved > 0 {
		parts = append(parts, Count(moved, noun)+" moved out")
	}
	if removed > 0 {
		parts = append(parts, Count(removed, "old "+noun))
	}
	if hooks {
		parts = append(parts, "updated hooks")
	}
	return strings.Join(parts, " and ")
}

// Count is n with noun in singular or plural.
func Count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// ReadFile reads a project file; a missing file reads as nil, no error.
func ReadFile(root, rel string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// Exists reports whether a project file exists.
func Exists(root, rel string) bool {
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil
}

// WriteFile replaces a project file, keeping its permissions, or creates it.
func WriteFile(root, rel string, data []byte) error {
	return files.Write(filepath.Join(root, filepath.FromSlash(rel)), data)
}

// Apply writes one host file for install, or shows it on a dry run, and
// reports the outcome in report, where the file is called shown.
func Apply(root, rel, shown string, out []byte, changed, dryRun bool, report *strings.Builder) error {
	switch {
	case !changed:
		fmt.Fprintf(report, "%s is up to date\n", shown)
	case dryRun:
		fmt.Fprintf(report, "would write %s:\n\n%s\n", shown, out)
	default:
		if err := WriteFile(root, rel, out); err != nil {
			return err
		}
		fmt.Fprintf(report, "wrote %s\n", shown)
	}
	return nil
}

// SameFolder tells whether two paths lead to one folder, through links or in
// another letter case.
func SameFolder(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

// RootVariants is root and, when it differs, the path it resolves to.
func RootVariants(root string) []string {
	out := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
		out = append(out, real)
	}
	return out
}
