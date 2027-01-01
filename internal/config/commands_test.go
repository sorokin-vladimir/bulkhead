package config

import (
	"slices"
	"strings"
	"testing"
)

func named(rules []CommandRule) []string {
	var out []string
	for _, r := range rules {
		out = append(out, r.Source+": "+r.Pattern.String())
	}
	return out
}

func TestCommandRulesOfBothConfigsAddUp(t *testing.T) {
	cfg := load(t,
		"[commands]\ndeny = [\"git push\"]\nask = [\"gh pr merge\"]\nallow = [\"git push --dry-run\"]\n",
		"[commands]\ndeny = [\"terraform destroy\"]\nask = [\"npm publish\"]\n")
	if got, want := named(cfg.DenyCommands), []string{"user: git push", "project: terraform destroy"}; !slices.Equal(got, want) {
		t.Errorf("deny: got %v, want %v", got, want)
	}
	if got, want := named(cfg.AskCommands), []string{"user: gh pr merge", "project: npm publish"}; !slices.Equal(got, want) {
		t.Errorf("ask: got %v, want %v", got, want)
	}
	if len(cfg.AllowCommands) != 1 || cfg.AllowCommands[0].String() != "git push --dry-run" {
		t.Errorf("allow: got %v", cfg.AllowCommands)
	}
	if !cfg.CommandsEnabled || len(cfg.Ignored) != 0 {
		t.Errorf("got enabled %v, ignored %+v", cfg.CommandsEnabled, cfg.Ignored)
	}
}

func TestOnlyTheUserLiftsCommandRules(t *testing.T) {
	const text = "[commands]\nenabled = false\nallow = [\"git push\"]\n"
	if cfg := load(t, text, ""); cfg.CommandsEnabled || len(cfg.AllowCommands) != 1 || len(cfg.Ignored) != 0 {
		t.Errorf("user config: got %+v", cfg)
	}
	cfg := load(t, "", text)
	if !cfg.CommandsEnabled || len(cfg.AllowCommands) != 0 {
		t.Errorf("project config: got %+v", cfg)
	}
	if got, want := cfg.IgnoredKeys(), []string{"commands.enabled", "commands.allow"}; !slices.Equal(got, want) {
		t.Errorf("ignored %v, want %v", got, want)
	}
}

// The built-in list is on by default, and a project may only turn it on.
func TestOnlyTheUserTurnsTheDestructiveListOff(t *testing.T) {
	const off, on = "[commands]\ndestructive = \"off\"\n", "[commands]\ndestructive = \"ask\"\n"
	for _, c := range []struct {
		user, project, want string
		ignored             []string
	}{
		{"", "", DestructiveAsk, nil},
		{off, "", DestructiveOff, nil},
		{"", off, DestructiveAsk, []string{"commands.destructive"}},
		{off, on, DestructiveAsk, nil},
		{off, off, DestructiveOff, nil},
	} {
		cfg := load(t, c.user, c.project)
		if cfg.Destructive != c.want || !slices.Equal(cfg.IgnoredKeys(), c.ignored) {
			t.Errorf("user %q, project %q: got %q, ignored %v", c.user, c.project, cfg.Destructive, cfg.IgnoredKeys())
		}
	}
}

func TestACommandRuleThatCannotWorkIsAnError(t *testing.T) {
	for text, hint := range map[string]string{
		"git push *":           `write "git push", it covers any arguments`,
		"git *":                `write "git", it covers any arguments`,
		"git pu*":              "globs",
		"* push":               "globs",
		"":                     "write the words",
		"  ":                   "write the words",
		"git add && git push":  "one plain command",
		"git push > log":       "one plain command",
		"git push | tee":       "one plain command",
		"git push &":           "one plain command",
		"A=1 git push":         "one plain command",
		"git $cmd":             "one plain command",
		"--force":              "one plain command",
		"git push -- --force":  "one plain command",
		"git push 'unfinished": "one plain command",
	} {
		home, root := t.TempDir(), t.TempDir()
		write(t, UserPath(home), "[commands]\ndeny = ['''"+text+"''']\n")
		_, err := Load(home, root)
		if err == nil || !strings.Contains(err.Error(), "commands.deny") || !strings.Contains(err.Error(), hint) {
			t.Errorf("%q: got %v, want %q", text, err, hint)
		}
	}
}
