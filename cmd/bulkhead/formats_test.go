package main

import (
	"strings"
	"testing"
)

func TestHookHonorsIgnoredFormats(t *testing.T) {
	// Put together here, so that no secret scanner takes it for a leak.
	token := "SK" + strings.Repeat("0a1b", 8)
	for _, tc := range []struct {
		config string
		masked bool
	}{
		{"", true},
		{"[secrets]\nignore_formats = [\"twilio-key\"]\n", false},
	} {
		e, root := verboseProject(t, tc.config)
		r := fire(e, root, "PostToolUse", "c1", "Bash", map[string]any{"command": "ls"}, map[string]any{"stdout": "sid " + token})
		if r.code != 0 || strings.Contains(r.stdout, "[REDACTED:FORMAT:twilio-key]") != tc.masked {
			t.Errorf("config %q: got %+v", tc.config, r)
		}
	}
}
