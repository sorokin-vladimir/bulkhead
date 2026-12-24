package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nested is a session project with a repository inside it, another inside
// that one, and a repository elsewhere, each with secrets of its own.
func nested(t *testing.T) (e env, root, elsewhere string) {
	t.Helper()
	e, root = setup(t)
	elsewhere = t.TempDir()
	put := func(path, text string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(root, ".bulkhead.toml"), "[secrets]\nprotect = [\"config/master.txt\"]\n")
	put(filepath.Join(root, "config/master.txt"), "main-Pass1")
	put(filepath.Join(root, "sub/.git/HEAD"), "x")
	put(filepath.Join(root, "sub/.bulkhead.toml"), "[secrets]\nprotect = [\"own/key.txt\"]\n")
	put(filepath.Join(root, "sub/own/key.txt"), "sub-Pass2")
	put(filepath.Join(root, "sub/secrets/a"), "sub-Pass3")
	put(filepath.Join(root, "sub/deep/.git/HEAD"), "x")
	put(filepath.Join(elsewhere, ".git/HEAD"), "x")
	put(filepath.Join(elsewhere, "secrets/b"), "else-Pass4")
	e.environ = append(e.environ, "CLAUDE_PROJECT_DIR="+root)
	return e, root, elsewhere
}

func TestRulesHoldAfterCdIntoAnotherRepository(t *testing.T) {
	e, root, elsewhere := nested(t)
	sub, deep := filepath.Join(root, "sub"), filepath.Join(root, "sub", "deep")
	for _, tc := range []struct {
		cwd, command string
		deny         bool
	}{
		{sub, "cat ../config/master.txt", true},
		{sub, "echo x > ../.claude/settings.json", true},
		{sub, "echo x > ../.bulkhead.toml", true},
		{sub, "cat own/key.txt", true},
		{sub, "cat secrets/a", true},
		{sub, "echo x > .claude/settings.json", true},
		{deep, "cat ../secrets/a", true},
		{deep, "cat ../../config/master.txt", true},
		// With slashes, as a shell on Windows needs it too.
		{elsewhere, "cat " + filepath.ToSlash(root) + "/config/master.txt", true},
		{elsewhere, "cat secrets/b", true},
		{sub, "cat HEAD", false},
		{elsewhere, "ls", false},
	} {
		got := fire(e, tc.cwd, "PreToolUse", "c", "Bash", map[string]any{"command": tc.command}, nil)
		if got.code != 0 || strings.Contains(got.stdout, `"deny"`) != tc.deny {
			t.Errorf("in %s, %s: got %+v", tc.cwd, tc.command, got)
		}
	}
}

func TestMaskingHoldsAfterCdIntoAnotherRepository(t *testing.T) {
	e, root, elsewhere := nested(t)
	const all = "main-Pass1 sub-Pass2 sub-Pass3 else-Pass4"
	for cwd, left := range map[string]string{
		// A repository the agent did not enter keeps rules of its own.
		root:                             "sub-Pass2 sub-Pass3 else-Pass4",
		filepath.Join(root, "sub"):       "else-Pass4",
		filepath.Join(root, "sub/deep"):  "else-Pass4",
		elsewhere:                        "sub-Pass2 sub-Pass3",
		filepath.Join(root, "sub/gone"):  "else-Pass4",
		filepath.Join(elsewhere, "gone"): "sub-Pass2 sub-Pass3",
	} {
		got := fire(e, cwd, "PostToolUse", "c", "Bash", map[string]any{"command": "x"}, all).stdout
		for _, v := range strings.Fields(all) {
			if strings.Contains(got, v) != strings.Contains(left, v) {
				t.Errorf("in %s: %s in %s", cwd, v, got)
			}
		}
	}
}

// Without a word from the host the directory of the event decides, as before.
func TestNestedRepositoryWithoutASessionDir(t *testing.T) {
	e, root, _ := nested(t)
	e.environ = e.environ[:1]
	got := fire(e, filepath.Join(root, "sub"), "PreToolUse", "c", "Bash", map[string]any{"command": "cat own/key.txt"}, nil)
	if !strings.Contains(got.stdout, `"deny"`) {
		t.Errorf("got %+v", got)
	}
}

func TestRepositoryAroundTheHomeFolderIsNotListed(t *testing.T) {
	e, root, _ := nested(t)
	around := filepath.Dir(e.home)
	if err := os.WriteFile(filepath.Join(around, ".bulkhead.toml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(filepath.Join(around, ".bulkhead.toml")) })
	if err := os.WriteFile(filepath.Join(e.home, "x.env"), []byte("A=home-Pass5"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := fire(e, e.home, "PostToolUse", "c", "Bash", map[string]any{"command": "x"}, "home-Pass5 main-Pass1").stdout
	if !strings.Contains(got, "home-Pass5") || strings.Contains(got, "main-Pass1") {
		t.Errorf("in %s of %s: got %s", e.home, root, got)
	}
}
