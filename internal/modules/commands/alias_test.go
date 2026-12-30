package commands

import (
	"os"
	"os/exec"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

func shellAliases(name string) (string, bool) {
	text, ok := map[string]string{
		"g":    "git",
		"gp":   "git push",
		"gst":  "git status",
		"git":  "git --no-pager",
		"_":    "sudo ",
		"both": "git status && git push",
		"tail": "git log | head",
		"a":    "b",
		"b":    "a",
	}[name]
	return text, ok
}

func TestShellAliasesAreFollowed(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push"), nil, nil).WithAliases(shellAliases)
	expect(t, m, core.Deny,
		`gp`,
		`gp --force origin`,
		`g push`,
		`git push`,
		`cd ../lib && gp`,
		`x=$(gp)`,
		`_ gp`,
		`_ git push`,
		`both`,
		`g "$cmd"`,
	)
	expect(t, m, core.Allow,
		`gst`,
		`g status`,
		`/usr/bin/gp`,
		`echo gp`,
		`g commit -m push`,
		`g commit -m "it's a push; git push"`,
		`tail push`,
		`a push`,
		`gpp`,
	)
}

func TestAnAllowOrARuleMayNameTheAlias(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push", "gst"), nil, []shell.Pattern{pattern(t, "gp")}).WithAliases(shellAliases)
	expect(t, m, core.Allow, `gp`)
	expect(t, m, core.Deny, `gst`, `g push`)
}

// repository is a folder with git aliases of its own.
func repository(t *testing.T, aliases map[string]string) string {
	t.Helper()
	// The aliases of whoever runs the tests stay out of it.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	run := func(args ...string) {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q")
	for name, text := range aliases {
		run("config", "alias."+name, text)
	}
	return dir
}

func TestGitAliasesAreFollowed(t *testing.T) {
	dir := repository(t, map[string]string{
		"please": "push --force-with-lease",
		"up":     "please origin",
		"st":     "status",
		"ship":   "!git add . && git push",
		"root":   "!pwd",
		"loop":   "loop2",
		"loop2":  "loop",
		"status": "push", // git does not take it: status is its own
	})
	m := New("/home/anna", rules(t, config.UserSource, "git push"), nil, nil).WithAliases(shellAliases)
	at := func(cwd, cmd string) core.Verdict {
		return m.Decide(core.Action{Kind: core.Command, Command: cmd, Cwd: cwd}).Verdict
	}
	for _, cmd := range []string{
		`git please`, `git please origin main`, `git up`, `git ship`, `git --no-pager please`, `g please`,
		`sh -c "git please"`, `git -c alias.zz=push zz`, `git -c alias.zz='!git push' zz`,
	} {
		if v := at(dir, cmd); v != core.Deny {
			t.Errorf("%s: got %s", cmd, v)
		}
	}
	for _, cmd := range []string{`git st`, `git root`, `git loop`, `git status`, `git nosuch`, `git log please`} {
		if v := at(dir, cmd); v != core.Allow {
			t.Errorf("%s: got %s", cmd, v)
		}
	}
	// The aliases are those of the repository git works in.
	other := t.TempDir()
	if v := at(other, `git please`); v != core.Allow {
		t.Errorf("elsewhere: got %s", v)
	}
	for _, cmd := range []string{`git -C ` + shellPath(dir) + ` please`, `cd ` + shellPath(dir) + ` && git please`} {
		if v := at(other, cmd); v != core.Deny {
			t.Errorf("%s: got %s", cmd, v)
		}
	}
}

func shellPath(p string) string { return "'" + p + "'" }

// Asking git costs a process, so it is asked only when the answer matters.
func TestGitIsAskedOnlyAboutWordsItDoesNotKnow(t *testing.T) {
	asked := 0
	m := New("/home/anna", rules(t, config.UserSource, "git push"), nil, nil)
	m.gitAlias = func([]string, []string, string) (string, bool) { asked++; return "", false }
	expect(t, m, core.Allow, `git status`, `git log`, `git commit -m x`, `ls`, `git`, `git --version`)
	expect(t, m, core.Deny, `git push`)
	if asked != 0 {
		t.Errorf("asked %d times for commands of git itself", asked)
	}
	expect(t, m, core.Allow, `git please`)
	if asked != 1 {
		t.Errorf("asked %d times for one unknown word", asked)
	}
}

// An alias that starts with ! runs any command, so rules about other programs
// need it too.
func TestAGitAliasMayRunAnotherProgram(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "npm publish"), nil, nil)
	m.gitAlias = func(_, _ []string, name string) (string, bool) { return "!npm publish", name == "release" }
	expect(t, m, core.Deny, `git release`, `git release --tag next`)
	expect(t, m, core.Allow, `git push`, `git other`)
}
