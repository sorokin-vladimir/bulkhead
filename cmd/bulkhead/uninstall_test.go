package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runUninstall runs the commands uninstall printed, as a person would.
func runUninstall(t *testing.T, out string) {
	t.Helper()
	if _, err := exec.LookPath("patch"); err != nil || runtime.GOOS == "windows" {
		t.Skip("no patch here")
	}
	_, command, ok := strings.Cut(out, "terminal:\n\n")
	command, _, end := strings.Cut(command, "\n\n")
	if !ok || !end {
		t.Fatalf("no command in %q", out)
	}
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = t.TempDir()
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s\n%s", err, data, command)
	}
}

// sameJSON compares what two settings files say, not how they are laid out.
func sameJSON(t *testing.T, got, want string) {
	t.Helper()
	norm := func(s string) string {
		var v any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatalf("%v: %s", err, s)
		}
		out, _ := json.Marshal(v)
		return string(out)
	}
	if norm(got) != norm(want) {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestUninstallUserGivesACommandThatTakesItAllOut(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude", "codex")
	const own = `{"model":"opus","permissions":{"deny":["Bash(rm -rf:*)","Read(~/.npmrc)"]},"env":{"A":"1"},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"mine"}]}]}}`
	writeFile(t, e.home, ".claude/settings.json", own)
	globalConfig(t, e, "[secrets]\n")
	call(e, "install", "--user")
	settings := filepath.Join(e.home, ".claude/settings.json")
	before := read(t, settings)

	r := call(e, "uninstall", "--user")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	hasAll(t, r.stdout, "nothing has changed yet", "~/.config/bulkhead/config.toml")
	hasNone(t, r.stdout, "commit")
	if read(t, settings) != before || !exists(e.home, ".claude/bulkhead.json") || !exists(e.home, ".codex/hooks.json") {
		t.Fatal("uninstall itself changes nothing")
	}

	runUninstall(t, r.stdout)
	// Read(~/.npmrc) was the person's before install, so it stays.
	sameJSON(t, read(t, settings), own)
	if exists(e.home, ".claude/bulkhead.json") || exists(e.home, ".codex/hooks.json") {
		t.Error("files with nothing but bulkhead's entries are gone")
	}
	if !exists(e.home, ".config/bulkhead/config.toml") {
		t.Error("the config stays")
	}
	hasAll(t, call(e, "uninstall", "--user").stdout, "nothing to remove")
}

func TestUninstallInAProject(t *testing.T) {
	e, root := setup(t)
	globalConfig(t, e, "[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	const codexOwn = "model = \"x\"\n\n[tools]\nweb = true\n"
	writeFile(t, root, ".codex/config.toml", codexOwn)
	call(e, "install", "--host", "claude")
	call(e, "install", "--host", "codex")
	if !exists(root, ".claude/bulkhead.local.json") {
		t.Fatal("the personal rules have a ledger")
	}
	r := call(e, "uninstall")
	hasAll(t, r.stdout, "commit")
	runUninstall(t, r.stdout)
	for _, rel := range []string{".claude/settings.json", ".claude/settings.local.json", ".claude/bulkhead.json", ".claude/bulkhead.local.json", ".codex/hooks.json"} {
		if exists(root, rel) {
			t.Errorf("%s held only bulkhead's entries: %s", rel, read(t, filepath.Join(root, rel)))
		}
	}
	if got := read(t, filepath.Join(root, ".codex/config.toml")); got != codexOwn {
		t.Errorf("got %q", got)
	}
}

func TestUninstallCountsTheRulesThatStay(t *testing.T) {
	const shared, local = ".claude/settings.json", ".claude/settings.local.json"
	e, root := setup(t)
	globalConfig(t, e, "[secrets]\nreadonly = [\"~/notes.txt\"]\n")
	// As secret-guard left them: no hooks, so install does not take them over.
	writeFile(t, root, shared, `{"permissions":{"deny":["Read(**/.env)","Edit(**/.env)","Bash(rm:*)"]}}`)
	writeFile(t, root, local, `{"permissions":{"deny":["Edit(~/notes.txt)"]}}`)
	want := []string{
		"2 rules in " + shared + " are the same as bulkhead's own and stay", "they may be yours",
		"1 rule in " + local + " is the same as one of bulkhead's own and stays", "it may be yours",
	}
	hasAll(t, call(e, "uninstall").stdout, append(want, "nothing to remove")...)

	call(e, "install", "--host", "claude")
	r := call(e, "uninstall")
	hasAll(t, r.stdout, append(want, "nothing has changed yet")...)
	runUninstall(t, r.stdout)
	hasAll(t, read(t, filepath.Join(root, shared)), "Read(**/.env)", "Bash(rm:*)")

	hasNone(t, call(e, "uninstall", "--host", "codex").stdout, "bulkhead's own")
	hasNone(t, call(e, "uninstall", "--user").stdout, "bulkhead's own")
}

func TestUninstallCountsTheUsersRulesThatStay(t *testing.T) {
	e, _ := setup(t)
	writeFile(t, e.home, ".claude/settings.json", `{"permissions":{"deny":["Read(~/.npmrc)"]}}`)
	call(e, "install", "--user", "--host", "claude")
	hasAll(t, call(e, "uninstall", "--user").stdout, "1 rule in ~/.claude/settings.json is the same")
}

// Taking bulkhead out must not depend on a config that can be read.
func TestUninstallWithABrokenConfig(t *testing.T) {
	e, root := setup(t)
	writeFile(t, root, ".claude/settings.json", `{"permissions":{"deny":["Read(**/.env)"]}}`)
	call(e, "install", "--host", "claude")
	globalConfig(t, e, "[secrets\n")
	r := call(e, "uninstall")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	hasAll(t, r.stdout, "nothing has changed yet", "1 rule in .claude/settings.json")
}

func TestUninstallIsSilentWhenNoRuleStays(t *testing.T) {
	e, root := setup(t)
	writeFile(t, root, ".claude/settings.json", `{"permissions":{"deny":["Bash(rm:*)"]}}`)
	call(e, "install", "--host", "claude")
	hasNone(t, call(e, "uninstall").stdout, "bulkhead's own")
}

func TestUninstallOneHost(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude", "codex")
	call(e, "install", "--user")
	out := call(e, "uninstall", "--user", "--host", "codex").stdout
	hasAll(t, out, "hooks.json")
	hasNone(t, out, "settings.json")
	if r := call(e, "uninstall", "--host", "vim"); r.code != 2 {
		t.Errorf("got %+v", r)
	}
}

func TestUninstallNamesTheOtherLevel(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--user", "--host", "claude")
	hasAll(t, call(e, "uninstall").stdout, "nothing to remove", "bulkhead uninstall --user")
}

func TestUninstallSaysTheSandboxStaysOn(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--host", "claude", "--strict")
	hasAll(t, call(e, "uninstall").stdout, "sandbox")
}

// What lies between the changed lines is the person's and may be private.
func TestUninstallShowsOnlyWhatItTakesOut(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--user", "--host", "claude")
	settings := filepath.Join(e.home, ".claude/settings.json")
	var middle []string
	for range 20 {
		middle = append(middle, `"private line"`)
	}
	text := strings.Replace(read(t, settings), "\n  \"hooks\":", "\n  \"mine\": [\n    "+strings.Join(middle, ",\n    ")+"\n  ],\n  \"hooks\":", 1)
	writeFile(t, e.home, ".claude/settings.json", text)
	out := call(e, "uninstall", "--user").stdout
	if n := strings.Count(out, "private line"); n > 6 {
		t.Errorf("only the lines around a change are shown, got %d", n)
	}
	runUninstall(t, out)
	hasAll(t, read(t, settings), "private line")
}

func TestTheAgentMayAskButNotUninstall(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--user", "--host", "claude")
	if r := call(e, "check", "--", "bulkhead uninstall --user"); r.code != 0 {
		t.Errorf("it only prints: %+v", r)
	}
	_, command, _ := strings.Cut(call(e, "uninstall", "--user").stdout, "terminal:\n\n")
	command, _, _ = strings.Cut(command, "\n\n")
	if r := call(e, "check", "--", command); r.code != 1 {
		t.Errorf("the printed command is the person's to run: %+v", r)
	}
}

func TestHookWithoutBulkheadSaysHowToGoOn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no sh here")
	}
	e, _ := setup(t)
	e = withHosts(t, e, "claude", "codex")
	call(e, "install", "--user")
	for file, names := range map[string][]string{
		".claude/settings.json": {".claude/settings.json", "~/.claude/settings.json"},
		".codex/hooks.json":     {".codex/hooks.json", "~/.codex/hooks.json"},
	} {
		var v struct {
			Hooks map[string][]struct{ Hooks []struct{ Command string } }
		}
		if err := json.Unmarshal([]byte(read(t, filepath.Join(e.home, file))), &v); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", "-c", v.Hooks["PreToolUse"][0].Hooks[0].Command)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Errorf("%s: the call is refused: %v %s", file, err, out)
		}
		hasAll(t, string(out), append(names, "https://github.com/sorokin-vladimir/bulkhead")...)
	}
}
