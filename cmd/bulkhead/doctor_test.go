package main

import (
	"regexp"
	"strings"
	"testing"
)

// flat is output with its line breaks and indents taken out, for a sentence
// that may be wrapped anywhere.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// The number of built-in rules may change, the look may not.
var ruleCount = regexp.MustCompile(`\d+ rules`)

func TestDoctorGroupsWrapsAndSumsUp(t *testing.T) {
	e, root := setup(t)
	e = withHosts(t, e, "claude", "codex")
	e.cwd = root
	call(e, "install", "--host", "claude")
	projectConfig(t, root, "[secrets]\nallow = [\".env\"]\n")
	writeFile(t, root, "secrets/prod", "k8Zq2LmX94vTpB71\n")
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		writeFile(t, root, "conf/"+name+"-token.txt", "x")
	}
	e.environ = append(e.environ, "DEMO_API_TOKEN=hunter2")

	r := call(e, "doctor")
	want := `Hosts
  ok    Claude Code   N rules, hooks in place, level default
  warn  Codex         not set up
                      -> bulkhead install --host codex

Config
  warn  ignored       1 entry of .bulkhead.toml has no effect: only the user
                      config may weaken the protection
                      secrets.allow
  ok    commands      deleting for good asks first

Files
  ok    guessed       1 file of unknown format, 1 value masked by guess
                      secrets/prod
  warn  uncovered     7 files look like secrets, no rule protects them
                      conf/a-token.txt
                      conf/b-token.txt
                      conf/c-token.txt
                      conf/d-token.txt
                      conf/e-token.txt
                      and 2 more
                      -> bulkhead protect <path>

Environment
  warn  variables     1 looks like a secret, the agent inherits it
                      DEMO_API_TOKEN
                      -> keep it in the Keychain, bulkhead docs links how

4 warnings, 0 failures
`
	if got := ruleCount.ReplaceAllString(r.stdout, "N rules"); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if r.code != 0 {
		t.Errorf("a warning does not fail the check: %d", r.code)
	}
}

func TestDoctorGivesEachProblemOfAHostItsLine(t *testing.T) {
	e, root := setup(t)
	e = withHosts(t, e, "claude")
	call(e, "install")
	writeFile(t, root, ".claude/settings.json", `{"permissions": {"deny": []}}`)
	r := call(e, "doctor")
	if r.code != 1 || strings.Count(r.stdout, "  fail  Claude Code   ") != 2 || !strings.Contains(r.stdout, "0 warnings, 2 failures\n") {
		t.Errorf("rules and hooks fail each on their own: %d\n%s", r.code, r.stdout)
	}
	if strings.Count(r.stdout, "-> bulkhead install --host claude\n") != 2 {
		t.Errorf("each says what to run:\n%s", r.stdout)
	}
}

// install skips a host nobody uses here, so doctor does not ask for it.
func TestDoctorLeavesOutAHostNotInUse(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude")
	call(e, "install")
	if r := call(e, "doctor"); strings.Contains(r.stdout, "Codex") {
		t.Errorf("got\n%s", r.stdout)
	}
	// Set up in the project it is checked anyway: CI has no home folder of it.
	call(e, "install", "--host", "codex")
	if r := call(e, "doctor"); !strings.Contains(r.stdout, "Codex") {
		t.Errorf("got\n%s", r.stdout)
	}
	none, _ := setup(t)
	none = withHosts(t, none)
	if r := call(none, "doctor"); !strings.Contains(flat(r.stdout), "warn hosts none found") {
		t.Errorf("no host at all is worth a warning:\n%s", r.stdout)
	}
}

func TestDoctorColorsOnlyTheStatusAndTheGroups(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude", "codex")
	call(e, "install", "--host", "claude")
	plain := call(e, "doctor").stdout
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("no color unless asked for: %q", plain)
	}
	e.color = true
	colored := call(e, "doctor").stdout
	for _, want := range []string{"\x1b[1mHosts\x1b[0m\n", "  \x1b[32mok\x1b[0m    Claude Code   ", "  \x1b[33mwarn\x1b[0m  Codex   "} {
		if !strings.Contains(colored, want) {
			t.Errorf("missing %q in %q", want, colored)
		}
	}
	if got := regexp.MustCompile(`\x1b\[\d+m`).ReplaceAllString(colored, ""); got != plain {
		t.Errorf("color changes nothing else:\n%s\nwant\n%s", got, plain)
	}
}

func TestColorIsForATerminalThatWantsIt(t *testing.T) {
	for _, tc := range []struct {
		terminal bool
		environ  []string
		want     bool
	}{
		{true, []string{"TERM=xterm-256color"}, true},
		{false, []string{"TERM=xterm-256color"}, false},
		{true, []string{"TERM=xterm", "NO_COLOR=1"}, false},
		{true, []string{"TERM=xterm", "NO_COLOR="}, true},
		{true, []string{"TERM=dumb"}, false},
	} {
		if got := wantsColor(tc.terminal, tc.environ); got != tc.want {
			t.Errorf("terminal %v, %v: got %v", tc.terminal, tc.environ, got)
		}
	}
}
