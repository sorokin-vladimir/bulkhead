package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitRepo turns the fixture project into a real repository.
func gitRepo(t *testing.T, root string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	git(t, root, "init", "-q")
	// Keep the person's global excludes out of the test.
	git(t, root, "config", "core.excludesFile", filepath.Join(t.TempDir(), "none"))
}

func git(t *testing.T, root string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestInstallKeepsTheLocalFileOutOfGit(t *testing.T) {
	e, root := setup(t)
	gitRepo(t, root)
	globalConfig(t, e, "[secret_guard]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	r := call(e, "install", "--host", "claude")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.local.json")), teleRule) {
		t.Fatal("the personal rule is in the local file")
	}
	if strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), teleRule) {
		t.Error("the committed file has no personal rule")
	}
	if !strings.Contains(read(t, filepath.Join(root, ".git/info/exclude")), "settings.local.json") || !strings.Contains(r.stdout, "info/exclude") {
		t.Errorf("the local file goes into the repo's own excludes, and install says so: %q", r.stdout)
	}
	if status := git(t, root, "status", "--porcelain", "--untracked-files=all"); strings.Contains(status, "settings.local.json") {
		t.Errorf("git must not offer the local file:\n%s", status)
	}
	r = call(e, "install", "--host", "claude")
	if strings.Count(read(t, filepath.Join(root, ".git/info/exclude")), "settings.local.json") != 1 || strings.Contains(r.stdout, "info/exclude") {
		t.Errorf("a second install adds nothing: %q", r.stdout)
	}
}

func TestInstallRefusesATrackedLocalFile(t *testing.T) {
	e, root := setup(t)
	gitRepo(t, root)
	p := filepath.Join(root, ".claude/settings.local.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, root, "add", ".claude/settings.local.json")
	globalConfig(t, e, "[secret_guard]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	r := call(e, "install", "--host", "claude")
	if read(t, p) != "{}\n" || !strings.Contains(r.stdout, "tracks") {
		t.Errorf("personal rules never go into a file git tracks: %+v", r)
	}
}

func TestInstallWithoutPersonalRulesWritesNoLocalFile(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	if _, err := os.Stat(filepath.Join(root, ".claude/settings.local.json")); err == nil {
		t.Error("no personal rules, no local file")
	}
}
