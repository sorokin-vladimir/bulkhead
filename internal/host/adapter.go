package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
)

// Protocol is a host's hook protocol: Host implements it.
type Protocol interface {
	Name() string
	Action(ev Event, env []string) core.Action
	Pre(d core.Decision) ([]byte, error)
	Post(out any, changed bool) ([]byte, error)
	Withhold(out any) ([]byte, error)
	Sent(v core.Verdict) core.Verdict
}

// Adapter is everything bulkhead knows about one host. Adding a host means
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

// HookState is how a project's host files stand with bulkhead's hooks.
type HookState int

// Hook states.
const (
	// HooksAbsent: the host is not set up in the project.
	HooksAbsent HookState = iota
	// HooksMissing: the host is set up but bulkhead's hooks are not there.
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

// CheckLegacy is the doctor check for secret-guard, which bulkhead replaces,
// still set up in a project.
const CheckLegacy = "secret-guard"

// Finding is the result of one doctor check.
type Finding struct {
	Status Status
	Check  string
	Detail string
}

const maxListed = 5

// List joins items for a message, naming at most a few.
func List(items []string) string {
	if len(items) <= maxListed {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(items)-maxListed)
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
	path := filepath.Join(root, filepath.FromSlash(rel))
	perm := fs.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

// Apply writes one host file for install, or shows it on a dry run, and
// reports the outcome in report.
func Apply(root, rel string, out []byte, changed, dryRun bool, report *strings.Builder) error {
	switch {
	case !changed:
		fmt.Fprintf(report, "%s is up to date\n", rel)
	case dryRun:
		fmt.Fprintf(report, "would write %s:\n\n%s\n", rel, out)
	default:
		if err := WriteFile(root, rel, out); err != nil {
			return err
		}
		fmt.Fprintf(report, "wrote %s\n", rel)
	}
	return nil
}

// RootVariants is root and, when it differs, the path it resolves to.
func RootVariants(root string) []string {
	out := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
		out = append(out, real)
	}
	return out
}
