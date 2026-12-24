package secrets

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// crooked is a project at home/work/app and a protected ~/docs/.secrets,
// with links that lead next to protected files.
func crooked(t *testing.T) (c Context, file string) {
	t.Helper()
	home := t.TempDir()
	root := filepath.Join(home, "work", "app")
	for _, f := range []string{"docs/.secrets", "docs/open.txt", "docs/sub/deep/x", "work/app/config/master.txt", "work/app/config/sub/x", "work/app/src/x", "work/app/.claude/settings.json", "work/app/.claude/sub/x"} {
		p := filepath.Join(home, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{
		"work/app/src/docs":   "docs/sub",
		"work/app/src/config": "work/app/config/sub",
		"work/app/src/claude": "work/app/.claude/sub",
		"work/app/src/hop":    "work/app/src/docs/deep",
	} {
		if err := os.Symlink(filepath.Join(home, filepath.FromSlash(to)), filepath.Join(home, filepath.FromSlash(link))); err != nil {
			t.Skip("no symlinks here:", err)
		}
	}
	set := rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()).
		With([]string{"~/docs/.secrets"}, nil, "user").With([]string{"config/master.txt"}, nil, "project")
	return Context{Cwd: root, Home: home, Set: set, Environ: []string{"D=docs"}}, filepath.Join(home, "docs", ".secrets")
}

func TestCrookedPathsAreDenied(t *testing.T) {
	c, file := crooked(t)
	paths := []string{
		// there and back
		`~/docs/../docs/../docs/.secrets`,
		`$HOME/docs/../docs/../docs/.secrets`,
		`"$HOME/$D/../$D/.secrets"`,
		`~/docs/sub/../sub/deep/../../.secrets`,
		`~/./docs/.//.secrets`,
		`~//docs///.secrets`,
		`../../docs/.secrets`,
		`../app/../../docs/../docs/.secrets`,
		`src/../../../docs/.secrets`,
		`nope/../../../docs/.secrets`,
		`./config/./../config/master.txt`,
		`config/../config/../config/master.txt`,
		`../app/config/master.txt`,
		`config/sub/../master.txt`,
	}
	if runtime.GOOS != "windows" {
		paths = append(paths,
			// up to the root; on Windows the drive stands in the way
			`../../../../../../../../../../../../../..`+file,
			// out through a link: .. leads to the folder of its target
			`src/docs/../.secrets`,
			`src/docs/deep/../../.secrets`,
			`src/hop/../../.secrets`,
			`src/hop/../../../docs/.secrets`,
			`src/config/../master.txt`,
			`./src/../src/config/../../config/master.txt`,
		)
	}
	if real, err := filepath.EvalSymlinks(file); err == nil && runtime.GOOS == "darwin" {
		// The data volume under its own name.
		paths = append(paths, "/System/Volumes/Data"+real)
	}
	for _, p := range paths {
		for _, cmd := range []string{"cat " + p, "cat < " + p, "f=" + p + "; cat \"$f\""} {
			if d := Command(cmd, c); !d.Deny {
				t.Errorf("allowed: %s", cmd)
			}
		}
	}
	m := New(c.Set, c.Home)
	for _, p := range []string{c.Home + "/docs/../docs/.secrets", c.Cwd + "/src/docs/../.secrets", c.Cwd + "/src/../config/master.txt"} {
		if runtime.GOOS == "windows" && p == c.Cwd+"/src/docs/../.secrets" {
			continue
		}
		if d := m.Decide(core.Action{Kind: core.Read, Paths: []string{p}, Cwd: c.Cwd}); d.Verdict != core.Deny {
			t.Errorf("Read allowed: %s", p)
		}
	}
}

func TestCrookedWritesToTheProtectionAreDenied(t *testing.T) {
	c, _ := crooked(t)
	paths := []string{
		`.claude/../.claude/settings.json`,
		`src/../.claude/./settings.json`,
		`../app/.claude/settings.json`,
		`.claude/sub/../settings.json`,
		`$HOME/work/../.config/bulkhead/config.toml`,
		`~/.config/new/../bulkhead/config.toml`,
	}
	if runtime.GOOS != "windows" {
		paths = append(paths, `src/claude/../settings.json`)
	}
	for _, p := range paths {
		for _, cmd := range []string{"echo x > " + p, "tee " + p, "cp README " + p, "rm " + p} {
			if d := Command(cmd, c); !d.Deny {
				t.Errorf("allowed: %s", cmd)
			}
		}
	}
}

func TestCrookedPathsToOpenFilesPass(t *testing.T) {
	c, _ := crooked(t)
	for _, cmd := range []string{
		`cat ~/docs/../docs/open.txt`,
		`cat src/../src/x`,
		`cat config/sub/../sub/x`,
		`cat src/docs/../open.txt`,
		`echo x > src/../src/new.txt`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s: %s", cmd, d.Reason)
		}
	}
}
