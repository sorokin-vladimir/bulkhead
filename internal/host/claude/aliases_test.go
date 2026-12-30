package claude

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func snapshot(t *testing.T, dir, name, text string, age time.Duration) {
	t.Helper()
	path := filepath.Join(dir, "shell-snapshots", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

const snapshotText = `# Snapshot file
unalias -a 2>/dev/null || true
# Functions
show () {
	echo "
alias -- fn='not an alias'"
}
# Shell Options
setopt autocd
# Aliases
alias -- -='cd -'
alias -- ...=../..
alias -- _='sudo '
alias -- g=git
alias -- gp='git push'
alias -- quoted='awk '\''{print $1}'\'' | sort'
alias ll='ls -l'
export PATH='/usr/bin:/bin'
`

func TestAliasesComeFromTheShellSnapshot(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude")
	snapshot(t, dir, "snapshot-zsh-new.sh", snapshotText, time.Minute)
	snapshot(t, dir, "snapshot-zsh-old.sh", "\n# Aliases\nalias -- gp='git pull'\nalias -- gone='ls'\n", time.Hour)
	find := New().Aliases(home, nil).Find
	for name, want := range map[string]string{
		"g": "git", "gp": "git push", "_": "sudo ", "...": "../..", "quoted": `awk '{print $1}' | sort`, "ll": "ls -l",
	} {
		if got, ok := find(name); !ok || got != want {
			t.Errorf("%s: got %q %v, want %q", name, got, ok, want)
		}
	}
	for _, name := range []string{"", "p", "gone", "fn", "PATH", "/usr/bin/gp", "gp=x", "push"} {
		if got, ok := find(name); ok {
			t.Errorf("%q is no alias, got %q", name, got)
		}
	}
}

func TestAliasesFollowTheConfigFolder(t *testing.T) {
	dir := t.TempDir()
	snapshot(t, dir, "snapshot-bash-a.sh", snapshotText, 0)
	if got, _ := New().Aliases(t.TempDir(), []string{"CLAUDE_CONFIG_DIR=" + dir}).Find("gp"); got != "git push" {
		t.Errorf("got %q", got)
	}
}

func TestWithoutASnapshotThereAreNoAliases(t *testing.T) {
	home := t.TempDir()
	if _, ok := New().Aliases(home, nil).Find("gp"); ok {
		t.Error("no snapshot, no alias")
	}
	snapshot(t, filepath.Join(home, ".claude"), "snapshot-zsh-x.sh", "alias -- gp='git push'\n", 0)
	if _, ok := New().Aliases(home, nil).Find("gp"); ok {
		t.Error("a file of another form gives none")
	}
}
