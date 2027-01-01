package commands

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// What git has of the files a command deletes, and what it does not.

// isRepository tells whether dir is the top of a repository or a worktree.
func isRepository(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

// repoOf is the top of the repository dir is in, or empty.
func repoOf(dir string) string {
	for {
		if isRepository(dir) {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			return ""
		}
		dir = up
	}
}

// buildFolders hold what a build or an install makes again. Being ignored is
// not enough: so is data/ with a local database in it.
var buildFolders = func() map[string]bool {
	out := map[string]bool{}
	for name := range strings.FieldsSeq(`
node_modules bower_components dist build out target bin obj coverage htmlcov __pycache__ venv
.next .nuxt .output .svelte-kit .astro .docusaurus .turbo .parcel-cache .vite .cache .angular .expo .nyc_output
.venv .tox .nox .pytest_cache .mypy_cache .ruff_cache .eggs .gradle .dart_tool .build DerivedData Pods
.terraform .serverless .aws-sam _build .zig-cache zig-out`) {
		out[name] = true
	}
	return out
}()

// remade tells whether an ignored file is one that programs write again.
func remade(name string) bool {
	return name == ".DS_Store" || name == "Thumbs.db" || strings.HasSuffix(name, ".pyc")
}

// notInGit says what of paths, all inside the project, git could not bring
// back; nothing when it has it all.
func (g ground) notInGit(paths, env []string) string {
	byRepo := map[string][]string{}
	var order []string
	for _, p := range paths {
		// A repository inside the project is a blank to the outer one.
		repo := repoOf(filepath.Dir(p))
		if byRepo[repo] == nil {
			order = append(order, repo)
		}
		byRepo[repo] = append(byRepo[repo], p)
	}
	var names []string
	files, changes := 0, 0
	for _, repo := range order {
		entries, err := status(repo, byRepo[repo], env)
		if err != nil {
			return gitIsSilent
		}
		for _, e := range entries {
			for _, target := range byRepo[repo] {
				lost := e.path
				if within(target, e.path) {
					lost = target
				} else if !within(e.path, target) {
					continue
				}
				if e.ignored && e.rebuilt(repo, lost) {
					continue
				}
				n := count(lost)
				if n == 0 {
					continue
				}
				if e.untracked {
					files += n
				} else {
					changes++
				}
				if name := g.show(target); !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
		}
	}
	var what []string
	if files > 0 {
		what = append(what, number(files, "file")+" that git does not have")
	}
	if changes > 0 {
		what = append(what, "uncommitted changes in "+number(changes, "file"))
	}
	if len(what) == 0 {
		return ""
	}
	return " " + g.verb + " " + list(names) + " for good: " + strings.Join(what, " and ")
}

// entry is a path git status names.
type entry struct {
	path string
	// untracked is true for ignored ones too.
	untracked, ignored bool
}

// rebuilt tells whether lost, which is e or inside it, comes back with a
// build: the ignored folder, or one below it, has to be called like one.
func (e entry) rebuilt(repo, lost string) bool {
	if remade(filepath.Base(lost)) {
		return true
	}
	info, err := os.Lstat(e.path)
	return err == nil && info.IsDir() &&
		slices.ContainsFunc(parts(filepath.Dir(e.path), lost), func(name string) bool { return buildFolders[name] })
}

// maxPathspecs keeps the command line of git short.
const maxPathspecs = 100

// status lists what of paths differs from the last commit, and what is not in
// it at all.
func status(repo string, paths, env []string) ([]entry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	// Without the locks a git command of the agent cannot run into this one.
	args := []string{"--no-optional-locks", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z",
		"--ignored=matching", "--untracked-files=all", "--no-renames", "--ignore-submodules=none", "--"}
	if len(paths) <= maxPathspecs {
		for _, p := range paths {
			// The letter case may differ from the one git knows.
			args = append(args, ":(top,literal,icase)"+strings.Join(parts(repo, p), "/"))
		}
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repo
	// These point git at another repository than the one the files are in.
	cmd.Env = slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains([]string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_NAMESPACE",
			"GIT_OBJECT_DIRECTORY", "GIT_LITERAL_PATHSPECS", "GIT_PREFIX"}, name)
	})
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var entries []entry
	for line := range strings.SplitSeq(string(out), "\x00") {
		if len(line) < 4 {
			continue
		}
		code, name := line[:2], line[3:]
		entries = append(entries, entry{
			path:      filepath.Join(repo, filepath.FromSlash(name)),
			untracked: code == "??" || code == "!!",
			ignored:   code == "!!",
		})
	}
	return entries, nil
}

// maxCount is where counting files stops.
const maxCount = 1000

// count is how many files are at p, up to one more than maxCount.
func count(p string) int {
	n := 0
	_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
		if d == nil {
			return nil // not there
		}
		// A folder that cannot be read may hold anything.
		if err != nil || !d.IsDir() {
			n++
		}
		if n > maxCount {
			return fs.SkipAll
		}
		return nil
	})
	return n
}

func number(n int, what string) string {
	switch {
	case n == 1:
		return "1 " + what
	case n > maxCount:
		return fmt.Sprintf("over %d %ss", maxCount, what)
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// maxNames is how many targets a question names.
const maxNames = 3

func list(names []string) string {
	if more := len(names) - maxNames; more > 0 {
		return strings.Join(names[:maxNames], ", ") + fmt.Sprintf(" and %d more", more)
	}
	return strings.Join(names, ", ")
}
