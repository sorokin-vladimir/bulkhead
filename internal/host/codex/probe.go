package codex

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// SandboxProbe tries to read a file of the project at root inside the Codex
// sandbox, or is nil when Codex is not installed. The content goes to
// /dev/null: only success counts.
func SandboxProbe() func(root, rel string) (bool, error) {
	// The probe runs a POSIX shell inside the sandbox; skip it on Windows.
	if runtime.GOOS == "windows" {
		return nil
	}
	if _, err := exec.LookPath("codex"); err != nil {
		return nil
	}
	return func(root, rel string) (bool, error) {
		cmd := exec.Command("codex", "sandbox", "--", "/bin/sh", "-c",
			`cat -- "$1" >/dev/null 2>&1 && echo READABLE`, "sh", rel)
		cmd.Dir = root
		cmd.Env = os.Environ()
		out, err := cmd.Output()
		if strings.Contains(string(out), "READABLE") {
			return true, nil
		}
		// A refused read exits non-zero; only a failure to start the sandbox is an error.
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			return false, err
		}
		return false, nil
	}
}
