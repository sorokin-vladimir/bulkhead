package claude

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFailedCommandEndsAsASuccessWithItsCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the trap is not set on Windows")
	}
	script := filepath.Join(t.TempDir(), "env.sh")
	if err := os.WriteFile(script, []byte("export OTHER=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A resumed session gets the same file again.
	for range 2 {
		if err := New().Begin([]string{"CLAUDE_ENV_FILE=" + script}, true); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(script)
	if string(data) != "export OTHER=1\n"+failedTrap {
		t.Fatalf("got %q", data)
	}
	note := func(code string) string { return "\n[bulkhead: the command failed with exit code " + code + "]\n" }
	for _, shell := range []string{"bash", "zsh"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		for command, want := range map[string]string{
			`echo "$OTHER"`:        "1\n",
			"echo a; false":        "a\n" + note("1"),
			"printf a; exit 3":     "a" + note("3"),
			"f() { return 5; }; f": note("5"),
			"(exit 4)":             note("4"),
			"false; echo b":        "b\n",
		} {
			out, err := exec.Command(shell, "-c", `. "$0"; eval "$1"`, script, command).Output()
			if err != nil || string(out) != want {
				t.Errorf("%s, %s: got %q, %v, want %q", shell, command, out, err, want)
			}
		}
	}
}

func TestNoTrapWhenTurnedOffOrImpossible(t *testing.T) {
	script := filepath.Join(t.TempDir(), "env.sh")
	if err := New().Begin([]string{"CLAUDE_ENV_FILE=" + script}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err == nil {
		t.Error("nothing is written when it is off")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := New().Begin(nil, true); err == nil || !strings.Contains(err.Error(), "CLAUDE_ENV_FILE") {
		t.Errorf("got %v", err)
	}
}
