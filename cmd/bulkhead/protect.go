package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// protectCmd adds a path to the config and brings the set-up hosts up to
// date. It only tightens, so the agent may run it too.
func protectCmd(args []string, e env) (string, int, error) {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	readonly := fs.Bool("readonly", false, "keep the file readable, ban changing it")
	user := fs.Bool("user", false, "write to your user config instead of the project's")
	path, err := onePath(fs, args, "protect")
	if err != nil {
		return "", 0, err
	}
	set, _, err := load(e)
	if err != nil {
		return "", 0, err
	}
	var b strings.Builder
	abs := absPath(e, path)
	_, isReadonly := set.MatchReadonly(abs, false)
	if line, protected := describe(set, path, abs); protected || (*readonly && isReadonly) {
		return line + "; nothing to do\n", 0, nil
	}
	pattern := patternFor(e, set.Root(), path, *user)
	if !*readonly {
		if why := defeated(e, set, path, abs, pattern, *user); why != "" {
			return why, 1, nil
		}
	}
	if !hasGlob(path) {
		if _, err := os.Stat(abs); err != nil {
			fmt.Fprintf(&b, "%s does not exist yet; the rule covers it once it does\n", path)
		}
	}
	key := config.KeyProtect
	if *readonly {
		key = config.KeyReadonly
	}
	file := configFile(e, set.Root(), *user)
	if _, err := config.AddPattern(file, key, pattern); err != nil {
		return "", 0, err
	}
	fmt.Fprintf(&b, "added %q to %s in %s\n", pattern, key, shown(e, file))
	if err := afterEdit(e, path, *user, &b); err != nil {
		return "", 0, err
	}
	return b.String(), 0, nil
}

// defeated tells why protecting path by pattern would change nothing: an
// allow rule opens it all the same. Empty when the rule has an effect.
func defeated(e env, set *rules.Set, path, abs, pattern string, user bool) string {
	source := config.ProjectSource
	if user {
		source = config.UserSource
	}
	after := set.With([]string{pattern}, nil, source)
	rule, ok := after.AllowedBy(abs)
	if !ok {
		return ""
	}
	if rule.Source == rules.DefaultSource {
		return fmt.Sprintf("nothing written: the built-in allow %q opens %s, and only a protect without a glob wins over it; name the file itself to protect it\n",
			rule.Pattern, path)
	}
	return fmt.Sprintf("nothing written: allow %q in %s opens %s and wins over protect; take it out there first\n",
		rule.Pattern, shown(e, config.UserPath(e.home)), path)
}

// unprotectCmd shows how to open a path up. It changes nothing itself, so an
// agent may run it: what it prints edits a file the hook guards against the
// agent, and only a person can run that.
func unprotectCmd(args []string, e env) (string, int, error) {
	fs := flag.NewFlagSet("unprotect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	user := fs.Bool("user", false, "edit your user config instead of the project's")
	path, err := onePath(fs, args, "unprotect")
	if err != nil {
		return "", 0, err
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	root := set.Root()
	abs := absPath(e, path)
	pattern := patternFor(e, root, path, *user)
	change, keys, err := config.WithoutPattern(configFile(e, root, *user), pattern)
	if err != nil {
		return "", 0, err
	}
	if len(keys) > 0 {
		what := fmt.Sprintf("takes %q out of %s in %s", pattern, strings.Join(keys, " and "), shown(e, change.Path))
		out, err := handOver(e, set, cfg, change, what, !*user)
		if err != nil {
			return "", 0, err
		}
		// Another rule may cover the path as well.
		source := config.ProjectSource
		if *user {
			source = config.UserSource
		}
		gone := func(entry config.Entry) bool { return entry == config.Entry{Pattern: pattern, Source: source} }
		cfg.Protect = slices.DeleteFunc(cfg.Protect, gone)
		cfg.Readonly = slices.DeleteFunc(cfg.Readonly, gone)
		line, _ := describe(ruleSet(e, cfg), path, abs)
		return out + "\nafter that: " + line + "\n", 0, nil
	}

	if rule, ok := set.Match(abs); ok {
		return offerAllow(e, set, cfg, path, abs, rule)
	}
	if rule, ok := set.MatchReadonly(abs, false); ok {
		if rule.Source == rules.GuardSource {
			return fmt.Sprintf("%s holds bulkhead's own protection, which no config can lift\n", path), 1, nil
		}
		return fmt.Sprintf("%s is read-only by %q (%s), which covers more than this file: edit that rule by hand\n",
			path, rule.Pattern, rule.Source), 1, nil
	}
	return path + ": not protected\n", 0, nil
}

// offerAllow lifts a ban that no line of the config names alone: a built-in
// pattern, or a glob that covers other files too. Only an allow in the user
// config can do that.
func offerAllow(e env, set *rules.Set, cfg config.Config, path, abs string, rule rules.Rule) (string, int, error) {
	why := "the built-in list"
	if rule.Source != rules.DefaultSource {
		why = shown(e, sourceFile(e, filepath.Dir(abs), rule.Source)) + ", and covers more than this file"
	}
	allow := personalPattern(e, abs)
	change, err := config.WithPattern(config.UserPath(e.home), config.KeyAllow, allow)
	if err != nil {
		return "", 0, err
	}
	out, err := handOver(e, set, cfg, change, fmt.Sprintf("adds %q to allow in %s", allow, shown(e, change.Path)), false)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%s is protected by %q from %s; only an allow in your user config lifts it\n\n%s", path, rule.Pattern, why, out), 0, nil
}

// handOver tells the person how to make a change that weakens the
// protection: a command that shows and applies it, and brings the hosts set
// up in the project up to date.
func handOver(e env, set *rules.Set, cfg config.Config, change config.Change, what string, commit bool) (string, error) {
	p, err := project(e, set, cfg)
	if err != nil {
		return "", err
	}
	var after, inProject []string
	for _, a := range adapters(e, cfg, false) {
		// The project config has no part in the person's own host settings.
		if !commit && a.SetUpForUser(e.home) {
			after = append(after, "bulkhead install --user --host "+a.Name())
		}
		if a.Hooks(p) != host.HooksAbsent && !atHome(e, p.Root) {
			inProject = append(inProject, "bulkhead install --host "+a.Name())
		}
	}
	if len(inProject) > 0 {
		after = append(append(after, "cd "+shellQuoted(set.Root())), inProject...)
	}
	return forThePerson(change, what, after, commit), nil
}

// forThePerson shows the command that makes a change and then runs each of
// after.
func forThePerson(change config.Change, what string, after []string, commit bool) string {
	out := "nothing has changed yet. This " + what + "; run it in your own terminal:\n\n" + patchCommand(change, after)
	if commit {
		out += "\nthen commit " + filepath.Base(change.Path)
		if len(after) > 0 {
			out += " and the host files that changed"
		}
		out += "\n"
	}
	return out
}

// afterEdit shows the rule that covers path now, brings every set-up host up
// to date, and says what to commit.
func afterEdit(e env, path string, user bool, b *strings.Builder) error {
	set, cfg, err := load(e)
	if err != nil {
		return err
	}
	line, _ := describe(set, path, absPath(e, path))
	b.WriteString(line + "\n")
	p, err := project(e, set, cfg)
	if err != nil {
		return err
	}
	u, _, err := userLevel(e)
	if err != nil {
		return err
	}
	var names []string
	setUp := 0
	for _, a := range adapters(e, cfg, false) {
		names = append(names, a.Name())
		if a.SetUpForUser(e.home) {
			setUp++
			if user {
				if msg := a.SyncUser(u, true); msg != "" {
					b.WriteString(msg + "\n")
				}
			}
		}
		if a.Hooks(p) == host.HooksAbsent || atHome(e, p.Root) {
			continue
		}
		setUp++
		if msg := a.Sync(p, true); msg != "" {
			b.WriteString(msg + "\n")
		}
	}
	if setUp == 0 {
		fmt.Fprintf(b, "no host is set up in this project yet: run bulkhead install --host %s\n", strings.Join(names, " or --host "))
		return nil
	}
	if !user {
		b.WriteString("commit .bulkhead.toml and the host files that changed\n")
	}
	return nil
}

// onePath parses the flags and returns the single path argument.
func onePath(fs *flag.FlagSet, args []string, cmd string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 1 {
		return "", fmt.Errorf("%s needs exactly one path", cmd)
	}
	return fs.Arg(0), nil
}

func hasGlob(p string) bool { return strings.ContainsAny(p, "*?[{") }

// patternFor turns a path into the pattern the config stores. A glob stays
// as it is. In the project config a path inside the project is relative to
// its root; a file at the root has no slash, so the rule covers that name at
// any depth, which only protects more. In the user config, which applies to
// every project, a path names this one file.
func patternFor(e env, root, p string, user bool) string {
	if hasGlob(p) {
		return p
	}
	abs := absPath(e, p)
	if !user {
		if rel, err := filepath.Rel(root, abs); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return personalPattern(e, abs)
}

// personalPattern names one file for the user config: under home with ~/,
// else by its absolute path.
func personalPattern(e env, abs string) string {
	if rel, err := filepath.Rel(e.home, abs); err == nil && !strings.HasPrefix(rel, "..") {
		return "~/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}

func configFile(e env, root string, user bool) string {
	if user {
		return config.UserPath(e.home)
	}
	return config.ProjectPath(root)
}

func sourceFile(e env, dir, source string) string {
	if source == config.UserSource {
		return config.UserPath(e.home)
	}
	return config.ProjectPath(projectRoot(dir))
}

// shown is a config path for messages, with ~/ for the home directory.
func shown(e env, p string) string {
	if rel, err := filepath.Rel(e.home, p); err == nil && !strings.HasPrefix(rel, "..") {
		return "~/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(p)
}
