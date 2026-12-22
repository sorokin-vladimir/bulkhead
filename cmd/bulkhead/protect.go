package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
	if !hasGlob(path) {
		if _, err := os.Stat(abs); err != nil {
			fmt.Fprintf(&b, "%s does not exist yet; the rule covers it once it does\n", path)
		}
	}
	key := config.KeyProtect
	if *readonly {
		key = config.KeyReadonly
	}
	pattern := patternFor(e, set.Root(), path, *user)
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

// unprotectCmd takes a path out of the config. It weakens the protection, so
// the hook refuses it to the agent: the person runs it in their terminal.
func unprotectCmd(args []string, e env) (string, int, error) {
	fs := flag.NewFlagSet("unprotect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	user := fs.Bool("user", false, "edit your user config instead of the project's")
	path, err := onePath(fs, args, "unprotect")
	if err != nil {
		return "", 0, err
	}
	set, _, err := load(e)
	if err != nil {
		return "", 0, err
	}
	root := set.Root()
	pattern := patternFor(e, root, path, *user)
	file := configFile(e, root, *user)
	var b strings.Builder
	removed := false
	for _, key := range []string{config.KeyProtect, config.KeyReadonly} {
		ok, err := config.RemovePattern(file, key, pattern)
		if err != nil {
			return "", 0, err
		}
		if ok {
			fmt.Fprintf(&b, "removed %q from %s in %s\n", pattern, key, shown(e, file))
			removed = true
		}
	}
	if removed {
		if err := afterEdit(e, path, *user, &b); err != nil {
			return "", 0, err
		}
		return b.String(), 0, nil
	}

	abs := absPath(e, path)
	if rule, ok := set.Match(abs); ok {
		return offerAllow(e, path, abs, rule, &b)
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
// config can do that; on a terminal it asks, elsewhere it prints the line.
func offerAllow(e env, path, abs string, rule rules.Rule, b *strings.Builder) (string, int, error) {
	why := "the built-in list"
	if rule.Source != rules.DefaultSource {
		why = shown(e, sourceFile(e, filepath.Dir(abs), rule.Source)) + ", and covers more than this file"
	}
	allow := personalPattern(e, abs)
	fmt.Fprintf(b, "%s is protected by %q from %s; only an allow in your user config lifts it\n", path, rule.Pattern, why)
	line := "allow = [" + strconv.Quote(allow) + "]"
	if !e.tty || e.in == nil || e.prompt == nil {
		fmt.Fprintf(b, "add to [secrets] in %s:\n  %s\n", shown(e, config.UserPath(e.home)), line)
		return b.String(), 1, nil
	}
	if _, err := fmt.Fprintf(e.prompt, "%sadd %s to your user config? [y/N] ", b.String(), line); err != nil {
		return "", 0, err
	}
	b.Reset()
	answer, err := bufio.NewReader(e.in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return "nothing changed\n", 1, nil
	}
	if _, err := config.AddPattern(config.UserPath(e.home), config.KeyAllow, allow); err != nil {
		return "", 0, err
	}
	fmt.Fprintf(b, "added %q to allow in %s\n", allow, shown(e, config.UserPath(e.home)))
	if err := afterEdit(e, path, true, b); err != nil {
		return "", 0, err
	}
	return b.String(), 0, nil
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
	var names []string
	setUp := 0
	for _, a := range adapters(e, cfg, false) {
		names = append(names, a.Name())
		if a.Hooks(p) == host.HooksAbsent {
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
