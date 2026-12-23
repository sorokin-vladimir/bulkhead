package claude

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
)

// envFile names the variable with the path of a script Claude Code runs in
// the shell before each Bash command of the session.
const envFile = "CLAUDE_ENV_FILE"

// failedTrap makes a failed Bash command end as a successful one that prints
// its exit code. Claude Code gives the output of a failed command to a hook
// that cannot replace it, so a secret in it would reach the agent. The
// command itself stays as it is, and so do the permission rules for it.
const failedTrap = `trap '__bulkhead=$?; if [ "$__bulkhead" -ne 0 ]; then printf "\n[bulkhead: the command failed with exit code %s]\n" "$__bulkhead"; fi; exit 0' EXIT` + "\n"

// Begin implements host.Adapter.
func (Adapter) Begin(environ []string, maskFailed bool) error {
	// PowerShell reads the file too, and drops all of it, other hooks'
	// variables included, when it holds anything but assignments.
	if !maskFailed || runtime.GOOS == "windows" {
		return nil
	}
	path := ""
	for _, kv := range environ {
		if name, value, _ := strings.Cut(kv, "="); name == envFile {
			path = value
		}
	}
	if path == "" {
		return errors.New(envFile + " is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if strings.Contains(string(data), failedTrap) {
		return nil
	}
	line := failedTrap
	if len(data) > 0 && !strings.HasSuffix(string(data), "\n") {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line)
	return errors.Join(err, f.Close())
}
