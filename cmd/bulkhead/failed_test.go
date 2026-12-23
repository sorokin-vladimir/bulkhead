package main

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestSessionStartSetsUpFailedCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nothing is set up on Windows")
	}
	for _, tc := range []struct {
		name, config, source, host string
		want                       bool
	}{
		{"default", "", "startup", "claude", true},
		{"after clear", "", "clear", "claude", true},
		{"turned off", "[secrets]\nmask_failed = false\n", "startup", "claude", false},
		{"module off", "[secrets]\nenabled = false\n", "startup", "claude", false},
		{"codex", "", "startup", "codex", false},
	} {
		e, root := setup(t)
		globalConfig(t, e, tc.config)
		if msg := startSession(t, e, root, tc.host, tc.source); msg != "" {
			t.Errorf("%s: got %q", tc.name, msg)
		}
		data, _ := os.ReadFile(strings.TrimPrefix(e.environ[0], "CLAUDE_ENV_FILE="))
		if got := strings.Contains(string(data), "EXIT"); got != tc.want {
			t.Errorf("%s: got %q", tc.name, data)
		}
	}
	e, root := setup(t)
	e.environ = nil
	if msg := startSession(t, e, root, "claude", "clear"); !strings.Contains(msg, "failed commands is not masked") {
		t.Errorf("the person hears when it cannot be set up: %q", msg)
	}
}
