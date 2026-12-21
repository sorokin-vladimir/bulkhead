package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/doctor"
)

// doctorCmd runs every check and reports one line per finding. It exits 1
// when a check fails, so it can gate CI.
func doctorCmd(e env) (string, int, error) {
	set, err := loadSet(e)
	if err != nil {
		return "", 0, err
	}
	root := set.Root()
	findings := doctor.Run(doctor.Env{
		Root:       root,
		CodexHome:  e.codexHome,
		Set:        set,
		Environ:    e.environ,
		Tracked:    gitTracked(root),
		CodexProbe: codexProbe(root),
	})
	var b strings.Builder
	code := 0
	for _, f := range findings {
		fmt.Fprintf(&b, "%-4s  %-11s  %s\n", f.Status, f.Check, f.Detail)
		if f.Status == doctor.Fail {
			code = 1
		}
	}
	return b.String(), code, nil
}

// gitTracked answers whether git tracks a path, or nil when root is no git repo.
func gitTracked(root string) func(string) bool {
	if err := exec.Command("git", "-C", root, "rev-parse", "--git-dir").Run(); err != nil {
		return nil
	}
	return func(rel string) bool {
		return exec.Command("git", "-C", root, "ls-files", "--error-unmatch", "--", rel).Run() == nil
	}
}

// codexProbe tries to read a file inside the Codex sandbox, or is nil when
// Codex is not installed. The content goes to /dev/null: only success counts.
func codexProbe(root string) func(string) (bool, error) {
	// The probe runs a POSIX shell inside the sandbox; skip it on Windows.
	if runtime.GOOS == "windows" {
		return nil
	}
	if _, err := exec.LookPath("codex"); err != nil {
		return nil
	}
	return func(rel string) (bool, error) {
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
