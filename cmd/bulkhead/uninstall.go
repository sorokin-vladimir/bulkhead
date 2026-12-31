package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/host/claude"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
)

// uninstallCmd shows how to take bulkhead out of the host settings. Like
// unprotect it changes nothing itself, so an agent may run it, but the hook
// refuses the agent what it prints.
func uninstallCmd(args []string, e env) (string, int, error) {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	user := fs.Bool("user", false, "take it out of your own host settings instead of the project's")
	name := fs.String("host", "", "one host; every host when left out")
	if err := fs.Parse(args); err != nil {
		return "", 0, err
	}
	if err := noArguments("uninstall", fs.Args()); err != nil {
		return "", 0, err
	}
	hosts := adapters(e, config.Config{}, false)
	if *name != "" {
		a, err := adapterNamed(e, config.Config{}, *name)
		if err != nil {
			return "", 0, errors.New("uninstall " + err.Error())
		}
		hosts = []host.Adapter{a}
	}
	root := projectRoot(e.cwd)
	where := "this project"
	remove := func(a host.Adapter) ([]host.Edit, error) { return a.Remove(root) }
	if *user {
		root, where = e.home, "your own host settings"
		remove = func(a host.Adapter) ([]host.Edit, error) { return a.RemoveUser(e.home) }
	} else if atHome(e, root) {
		return "", 0, errors.New("this is your home directory, where the host files are your own settings and not a project's: run bulkhead uninstall --user")
	}

	var edits []host.Edit
	everywhere := false
	for _, a := range hosts {
		got, err := remove(a)
		if err != nil {
			return "", 0, err
		}
		edits = append(edits, got...)
		everywhere = everywhere || !*user && a.SetUpForUser(e.home)
	}
	var out strings.Builder
	if len(edits) == 0 {
		fmt.Fprintf(&out, "nothing to remove: bulkhead is not set up in %s\n", where)
	} else {
		fmt.Fprintf(&out, "nothing has changed yet. This takes bulkhead out of %s; run it in your own terminal:\n\n%s\n", where, editCommands(edits))
		if !*user {
			out.WriteString("then commit the files that changed\n")
			if data, err := host.ReadFile(root, claude.SettingsRel); err == nil && install.LevelOf(data) == install.Strict {
				fmt.Fprintf(&out, "the sandbox in %s stays on; turn it off there if you do not want it\n", claude.SettingsRel)
			}
		}
	}
	if slices.ContainsFunc(hosts, func(a host.Adapter) bool { return a.Name() == host.Claude.Name() }) {
		for _, k := range keptRules(e, *user, edits) {
			if k.Rules == 1 {
				fmt.Fprintf(&out, "1 rule in %s is the same as one of bulkhead's own and stays: install did not add it, so it may be yours\n", k.File)
				continue
			}
			fmt.Fprintf(&out, "%d rules in %s are the same as bulkhead's own and stay: install did not add them, so they may be yours\n", k.Rules, k.File)
		}
	}
	if everywhere {
		out.WriteString("your own host settings still have bulkhead, for every project; to take it out there: bulkhead uninstall --user\n")
	}
	if len(edits) == 0 {
		return out.String(), 0, nil
	}
	if left := leftBehind(e); len(left) > 0 {
		fmt.Fprintf(&out, "your config and the journal stay: %s\n", strings.Join(left, ", "))
	}
	out.WriteString("remove the program itself last: hooks left in any project refuse every call without it\n")
	return out.String(), 0, nil
}

// keptRules counts the rules like bulkhead's own that stay after edits. With
// a config that cannot be read it goes by the built-in list: taking bulkhead
// out must not wait until the config is mended.
func keptRules(e env, user bool, edits []host.Edit) []claude.Kept {
	if user {
		cfg, err := config.Load(e.home)
		if err != nil {
			cfg = config.Default()
		}
		return claude.KeptForUser(userFor(e, cfg), edits)
	}
	roots := e.roots()
	cfg, err := config.Load(e.home, roots...)
	if err != nil {
		cfg = config.Default()
	}
	p, err := project(e, setFor(e, roots, cfg), cfg)
	if err != nil {
		return nil
	}
	return claude.KeptInProject(p.Root, p.Projection, edits)
}

// leftBehind names what bulkhead keeps for the person and does not remove.
func leftBehind(e env) []string {
	var out []string
	for _, p := range []string{config.UserPath(e.home), journalDir(e)} {
		if _, err := os.Stat(p); err == nil {
			out = append(out, shown(e, p))
		}
	}
	return out
}

// editCommands are the shell commands that make edits, in order. Each needs
// the one before it, so a file that changed meanwhile stops them all.
func editCommands(edits []host.Edit) string {
	var commands, bodies []string
	for _, c := range edits {
		if c.Own {
			commands = append(commands, "rm "+shellQuoted(c.Path))
			continue
		}
		path := c.Path
		// patch refuses to write through a link, as dotfiles often are.
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
		patch := "patch "
		if c.After == "" {
			// It removes the emptied file, and only when it held just this.
			patch = "patch -E "
		}
		commands = append(commands, patch+shellQuoted(path)+" <<'EOF'")
		bodies = append(bodies, unified(c.Before, c.After)+"EOF\n")
	}
	return strings.Join(commands, " && ") + "\n" + strings.Join(bodies, "")
}
