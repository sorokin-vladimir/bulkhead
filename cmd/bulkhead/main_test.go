package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type result struct {
	code   int
	stdout string
	stderr string
}

func setup(t *testing.T) (env, string) {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".env":         "API_TOKEN=hunter2\nEMPTY=\n",
		".env.example": "API_TOKEN=\n",
		"src/app.go":   "package app\n",
	}
	for name, text := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Claude Code gives its SessionStart hooks this file.
	environ := []string{"CLAUDE_ENV_FILE=" + filepath.Join(t.TempDir(), "env.sh")}
	return env{cwd: filepath.Join(root, "src"), home: home, codexHome: t.TempDir(), environ: environ}, root
}

func call(e env, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(args, e, &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

func TestCheckReportsProtectedPath(t *testing.T) {
	e, _ := setup(t)
	r := call(e, "check", "../.env")
	if r.code != 1 || !strings.Contains(r.stdout, "protected") || !strings.Contains(r.stdout, ".env") {
		t.Errorf("got %+v", r)
	}
}

func TestCheckReportsOpenPath(t *testing.T) {
	e, _ := setup(t)
	r := call(e, "check", "../.env.example", "app.go")
	if r.code != 0 || strings.Count(r.stdout, "not protected") != 2 {
		t.Errorf("got %+v", r)
	}
}

func TestCheckUsesProjectConfig(t *testing.T) {
	e, root := setup(t)
	cfg := "[secrets]\nprotect = [\"src/**\"]\n"
	if err := os.WriteFile(filepath.Join(root, ".bulkhead.toml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	r := call(e, "check", "app.go")
	if r.code != 1 || !strings.Contains(r.stdout, "src/**") || !strings.Contains(r.stdout, "project") {
		t.Errorf("got %+v", r)
	}
}

func TestCheckReportsReadonlyPath(t *testing.T) {
	e, root := setup(t)
	cfg := "[secrets]\nreadonly = [\"src/policy.yml\"]\n"
	if err := os.WriteFile(filepath.Join(root, ".bulkhead.toml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	r := call(e, "check", "policy.yml", "../.bulkhead.toml")
	if r.code != 0 || strings.Count(r.stdout, "read-only") != 2 ||
		!strings.Contains(r.stdout, "src/policy.yml") || !strings.Contains(r.stdout, "self-protection") {
		t.Errorf("a read-only path is readable, so check exits 0 and names the rule: %+v", r)
	}
}

func TestKeysListsNamesWithoutValues(t *testing.T) {
	e, _ := setup(t)
	r := call(e, "keys", "../.env")
	if r.code != 0 || strings.Contains(r.stdout+r.stderr, "hunter2") {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(r.stdout, "API_TOKEN") || !strings.Contains(r.stdout, "EMPTY") {
		t.Errorf("got %+v", r)
	}
}

func TestVersionPrintsBuildVersion(t *testing.T) {
	e, _ := setup(t)
	old := version
	version = "1.2.3"
	t.Cleanup(func() { version = old })
	for _, arg := range []string{"version", "--version"} {
		if r := call(e, arg); r.code != 0 || r.stdout != "bulkhead 1.2.3\n" {
			t.Errorf("%s: got %+v", arg, r)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	e, _ := setup(t)
	if r := call(e, "nope"); r.code != 2 || !strings.Contains(r.stderr, "usage") {
		t.Errorf("got %+v", r)
	}
}

func TestBrokenConfigFailsLoudly(t *testing.T) {
	e, root := setup(t)
	if err := os.WriteFile(filepath.Join(root, ".bulkhead.toml"), []byte("[secrets\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := call(e, "check", "app.go"); r.code != 2 {
		t.Errorf("got %+v", r)
	}
}
