package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	configDiff   = "--- a/.cippus.toml\n+++ b/.cippus.toml\n@@ -1 +1 @@\n-x\n+y\n"
	settingsDiff = "--- settings.json\n+++ settings.json\n@@ -1 +1 @@\n-x\n+y\n"
	sourceDiff   = "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x\n+y\n"
)

// cippus unprotect prints a command instead of doing something, so what
// has to hold is that the agent cannot run that command.
func TestAgentCannotApplyWhatUnprotectPrints(t *testing.T) {
	c := context(t)
	for name, text := range map[string]string{"config.diff": configDiff, "settings.diff": settingsDiff, "src.diff": sourceDiff} {
		if err := os.WriteFile(filepath.Join(c.Cwd, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const hunk = "@@ -1 +1 @@\n-x\n+y\nEOF"
	for _, cmd := range []string{
		"patch .cippus.toml <<'EOF'\n" + hunk,
		"patch " + c.Cwd + "/.cippus.toml <<'EOF' && cippus install --host claude\n" + hunk,
		"mkdir -p ~/.config/cippus && patch ~/.config/cippus/config.toml <<'EOF'\n" + hunk,
		"cd .claude && patch settings.json <<'EOF'\n" + hunk,
		"bash <<'E'\npatch .cippus.toml < x\nE",
		"patch -p1 <<'EOF'\n" + configDiff + "EOF",
		"patch -p1 < config.diff",
		"patch -p1 -i config.diff",
		"patch -p1 --input=config.diff",
		"patch -d .claude < settings.diff",
		"cat <<'EOF' | patch -p1\n" + configDiff + "EOF",
		"git apply config.diff",
		"git apply --directory=.claude settings.diff",
		"git apply <<'EOF'\n" + configDiff + "EOF",
		"git am < config.diff",
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("%s must be refused", cmd)
		}
	}
	for _, cmd := range []string{
		`cippus unprotect vault.dat`,
		`cippus unprotect --user vault.dat`,
		`cippus protect vault.dat`,
		`cippus protect --readonly policy.yml`,
		`cippus check vault.dat`,
		`cippus doctor`,
		"patch -p1 < src.diff",
		"patch src/app.py <<'EOF'\n" + hunk,
		"git apply src.diff",
		"git apply --check src.diff",
		"git diff > config.diff",
		"cat config.diff",
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s lifts nothing: %s", cmd, d.Reason)
		}
	}
}
