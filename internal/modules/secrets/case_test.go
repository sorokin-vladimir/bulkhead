package secrets

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// The file systems of macOS and Windows open a file under any case of its
// name, and so do their shells with a command.
func TestLetterCaseDoesNotMatterWhereFilesIgnoreIt(t *testing.T) {
	c := copying(t)
	upper := strings.ToUpper(c.Cwd)
	denied := []string{
		`cat .ENV`,
		`cat .Env`,
		`cat CONFIG/Master.TXT`,
		`cat SECRETS/db.yml`,
		`cat ~/.AWS/Credentials`,
		`cat ` + filepath.ToSlash(upper) + `/config/master.txt`,
		`cd CONFIG && cat MASTER.txt`,
		`echo x > .Claude/settings.json`,
		`echo x > .claude/SETTINGS.JSON`,
		`echo x > .BULKHEAD.toml`,
		`rm -rf .CLAUDE`,
		`cp -R evil/.claude/. .Claude`,
		`echo x > ~/.Config/Bulkhead/config.toml`,
		`echo x > .GIT/hooks/pre-commit`,
		// letters the file system takes for s and k
		"cat ~/.aw\u017f/credentials",
		"echo x > .claude/\u017fettings.json",
		// commands
		`CAT .env`,
		`Bash -c "cat .env"`,
		`ENV`,
		`Bulkhead unprotect x`,
		`GIT config core.hooksPath x`,
	}
	allowed := []string{`cat .ENV.example`, `cat README.MD`, `echo x > SRC/new.txt`}
	if !rules.FoldsCase {
		denied, allowed = nil, append(allowed, `cat CONFIG/Master.TXT`, `echo x > .Claude/settings.json`)
	}
	for _, cmd := range denied {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("allowed: %s", cmd)
		}
	}
	for _, cmd := range allowed {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s: %s", cmd, d.Reason)
		}
	}
	if !rules.FoldsCase {
		return
	}
	m := New(c.Set, c.Home)
	for _, a := range []core.Action{
		{Kind: core.Read, Paths: []string{filepath.Join(c.Cwd, "CONFIG", "master.txt")}},
		{Kind: core.Write, Paths: []string{filepath.Join(c.Cwd, ".Claude", "settings.json")}},
		{Kind: core.Write, Paths: []string{filepath.Join(upper, ".claude", "settings.json")}},
	} {
		a.Cwd = c.Cwd
		if d := m.Decide(a); d.Verdict != core.Deny {
			t.Errorf("allowed: %v", a.Paths)
		}
	}
}

func TestPatternInAnotherCaseStillCovers(t *testing.T) {
	if !rules.FoldsCase {
		t.Skip("letter case matters here")
	}
	c := copying(t)
	c.Set = c.Set.With([]string{"Good/SRC/**", "*.PASS"}, nil, "project")
	for _, cmd := range []string{`cat good/src/a.go`, `cat x.pass`, `cat X.Pass`} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("allowed: %s", cmd)
		}
	}
}
