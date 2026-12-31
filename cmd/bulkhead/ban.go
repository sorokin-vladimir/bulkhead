package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// banCmd adds a rule about a command to the config. It only tightens, so the
// agent may run it too.
func banCmd(args []string, e env) (string, int, error) {
	fs := flag.NewFlagSet("ban", flag.ContinueOnError)
	ask := fs.Bool("ask", false, "ask you each time instead of refusing")
	rule, user, err := oneRule(fs, args)
	if err != nil {
		return "", 0, err
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	key, source := config.KeyDeny, config.ProjectSource
	if *ask {
		key = config.KeyAsk
	}
	if user {
		source = config.UserSource
	}
	file := configFile(e, set.Root(), user)
	own := shown(e, config.UserPath(e.home))
	if !cfg.CommandsEnabled {
		return fmt.Sprintf("nothing written: enabled = false under [commands] in %s turns every rule about commands off; take it out there first\n", own), 1, nil
	}
	if i := slices.IndexFunc(cfg.AllowCommands, func(p shell.Pattern) bool { return p.Covers(rule) }); i >= 0 {
		return fmt.Sprintf("nothing written: allow %q in %s wins over any rule about `%s`; take it out there first\n",
			cfg.AllowCommands[i], own, rule), 1, nil
	}
	if r, ok := covering(cfg.DenyCommands, rule, source); ok {
		if *ask {
			return fmt.Sprintf("nothing written: `%s` is banned by %q in %s. ban only tightens, and to ask is weaker than to refuse. "+
				"To be asked instead, take the ban out first: bulkhead %s\n", rule, r.Pattern, shown(e, file), unbanCall(r.Pattern, user)), 1, nil
		}
		return fmt.Sprintf("`%s` is banned by %q in %s; nothing to do\n", rule, r.Pattern, shown(e, file)), 0, nil
	}
	if r, ok := covering(cfg.AskCommands, rule, source); ok && *ask {
		return fmt.Sprintf("`%s` asks first by %q in %s; nothing to do\n", rule, r.Pattern, shown(e, file)), 0, nil
	}

	change, moved, err := config.WithCommand(file, key, rule)
	if err != nil {
		return "", 0, err
	}
	if err := change.Write(); err != nil {
		return "", 0, err
	}
	var b strings.Builder
	if moved {
		fmt.Fprintf(&b, "moved %q from ask to deny in %s\n", rule, shown(e, file))
	} else {
		fmt.Fprintf(&b, "added %q to %s in %s\n", rule, key, shown(e, file))
	}
	for _, p := range cfg.AllowCommands {
		if p.Overlaps(rule) {
			fmt.Fprintf(&b, "allow %q in %s still opens what it names\n", p, own)
		}
	}
	if rule.HasLongFlag() {
		b.WriteString("a long option does not cover its short form: when there is one, ban it too\n")
	}
	held, err := rulesHeld(e)
	if err != nil {
		return "", 0, err
	}
	switch {
	case held && user:
		b.WriteString("it holds from the next command on, in every project where bulkhead's hooks run\n")
	case held:
		b.WriteString("it holds from the next command on, in this project\n")
	case user:
		b.WriteString("no host is set up yet, so nothing holds the rule: run bulkhead install --user\n")
	default:
		b.WriteString("no host is set up yet, so nothing holds the rule: run bulkhead install\n")
	}
	if !user {
		b.WriteString("commit .bulkhead.toml; a bulkhead older than 0.2.0 cannot read rules about commands and refuses every call\n")
	}
	return b.String(), 0, nil
}

// unbanCmd shows how to let a command run again. Like unprotect it changes
// nothing itself: what it prints edits a file the hook guards against the
// agent.
func unbanCmd(args []string, e env) (string, int, error) {
	rule, user, err := oneRule(flag.NewFlagSet("unban", flag.ContinueOnError), args)
	if err != nil {
		return "", 0, err
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	source := config.ProjectSource
	if user {
		source = config.UserSource
	}
	change, keys, err := config.WithoutCommand(configFile(e, set.Root(), user), rule)
	if err != nil {
		return "", 0, err
	}
	if len(keys) > 0 {
		what := fmt.Sprintf("takes %q out of %s in %s", rule, strings.Join(keys, " and "), shown(e, change.Path))
		gone := func(r config.CommandRule) bool { return r.Source == source && r.Pattern.Same(rule) }
		cfg.DenyCommands = slices.DeleteFunc(cfg.DenyCommands, gone)
		cfg.AskCommands = slices.DeleteFunc(cfg.AskCommands, gone)
		return forThePerson(change, what, nil, !user) + "\nafter that: " + describeRule(cfg, rule) + "\n", 0, nil
	}

	sources := []string{source}
	if user {
		if slices.ContainsFunc(cfg.AllowCommands, func(p shell.Pattern) bool { return p.Covers(rule) }) {
			return describeRule(cfg, rule) + "; nothing to do\n", 0, nil
		}
		sources = append(sources, config.ProjectSource)
	}
	for _, source := range sources {
		for _, list := range []struct {
			does  string
			rules []config.CommandRule
		}{{"is banned", cfg.DenyCommands}, {"asks first", cfg.AskCommands}} {
			r, ok := covering(list.rules, rule, source)
			if !ok {
				continue
			}
			why := fmt.Sprintf("`%s` %s by %q in %s", rule, list.does, r.Pattern, shown(e, configFile(e, set.Root(), source == config.UserSource)))
			if !r.Pattern.Same(rule) {
				why += ", which covers more than this command"
			}
			if !user {
				return fmt.Sprintf("%s: edit that rule by hand. An allow has no effect in a project's config; to open the command for you alone, run bulkhead %s\n",
					why, unbanCall(rule, true)), 1, nil
			}
			return openForThePerson(e, rule, r, why)
		}
	}
	if !user {
		return fmt.Sprintf("`%s`: no rule covers it in %s\n", rule, shown(e, change.Path)), 0, nil
	}
	return describeRule(cfg, rule) + "\n", 0, nil
}

// openForThePerson offers an allow in the user config, which wins over r.
func openForThePerson(e env, rule shell.Pattern, r config.CommandRule, why string) (string, int, error) {
	change, _, err := config.WithCommand(config.UserPath(e.home), config.KeyAllow, rule)
	if err != nil {
		return "", 0, err
	}
	what := fmt.Sprintf("adds %q to allow in %s, which opens it for you", rule, shown(e, change.Path))
	out := why + "\n\n" + forThePerson(change, what, nil, false)
	if r.Source == config.ProjectSource && r.Pattern.Same(rule) {
		out += "\nto open it for everyone who works on the project: bulkhead " + unbanCall(rule, false) + "\n"
	}
	return out, 0, nil
}

// describeRule says what cfg does about the commands of a rule.
func describeRule(cfg config.Config, rule shell.Pattern) string {
	head := fmt.Sprintf("`%s`: ", rule)
	for _, p := range cfg.AllowCommands {
		if p.Covers(rule) {
			return head + fmt.Sprintf("opened by allow %q", p)
		}
	}
	var parts []string
	for _, list := range []struct {
		does  string
		rules []config.CommandRule
	}{{"banned", cfg.DenyCommands}, {"asks first", cfg.AskCommands}} {
		for _, r := range list.rules {
			if r.Pattern.Covers(rule) {
				return head + fmt.Sprintf("%s by %q (%s)", list.does, r.Pattern, r.Source)
			}
			if r.Pattern.Overlaps(rule) {
				parts = append(parts, fmt.Sprintf("%q (%s)", r.Pattern, r.Source))
			}
		}
	}
	if len(parts) == 0 {
		return head + "no rule covers it"
	}
	return head + "no rule covers it, only a part of it: " + strings.Join(parts, ", ")
}

// oneRule parses the flags of ban and unban and their single argument. user
// tells the person's config from the project's.
func oneRule(fs *flag.FlagSet, args []string) (rule shell.Pattern, user bool, err error) {
	fs.SetOutput(io.Discard)
	project := fs.Bool("project", false, "the project's config instead of yours")
	own := fs.Bool("user", false, "your user config, as without it")
	if err := fs.Parse(args); err != nil {
		return rule, false, err
	}
	if *own && *project {
		return rule, false, errors.New("--user and --project do not go together")
	}
	if fs.NArg() != 1 {
		return rule, false, fmt.Errorf("%s needs one command in quotes, after the options: bulkhead %s \"git push\"", fs.Name(), fs.Name())
	}
	rule, err = shell.ParsePattern(fs.Arg(0))
	return rule, !*project, err
}

// covering is the first rule of a config that catches all that rule does.
func covering(list []config.CommandRule, rule shell.Pattern, source string) (config.CommandRule, bool) {
	for _, r := range list {
		if r.Source == source && r.Pattern.Covers(rule) {
			return r, true
		}
	}
	return config.CommandRule{}, false
}

// unbanCall is the arguments that take a rule out of a config.
func unbanCall(rule shell.Pattern, user bool) string {
	call := "unban "
	if !user {
		call += "--project "
	}
	if text := rule.String(); !strings.ContainsAny(text, "\"\\$`!") {
		return call + `"` + text + `"`
	}
	return call + shellQuoted(rule.String())
}

// rulesHeld tells whether the hook of any host runs here: nothing else holds
// a rule about commands.
func rulesHeld(e env) (bool, error) {
	set, cfg, err := load(e)
	if err != nil {
		return false, err
	}
	p, err := project(e, set, cfg)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(adapters(e, cfg, false), func(a host.Adapter) bool {
		return a.SetUpForUser(e.home) || a.Hooks(p) != host.HooksAbsent
	}), nil
}
