package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionStartTellsTheNewName(t *testing.T) {
	e, root := setup(t)
	for source, want := range map[string]bool{"startup": true, "resume": true, "clear": false, "compact": false} {
		for _, hostName := range []string{"claude", "codex"} {
			if msg := sessionMessage(t, e, root, hostName, source); strings.Contains(msg, renamed) != want {
				t.Errorf("%s, %s: got %q", hostName, source, msg)
			}
		}
	}
}

// An agent or a script has no terminal, and must not hear of it.
func TestCommandsTellTheNewNameInATerminalOnly(t *testing.T) {
	e, _ := setup(t)
	for _, args := range [][]string{{}, {"help"}, {"version"}, {"check", "app.go"}, {"doctor"}, {"nope"}} {
		e.tty = false
		plain := call(e, args...)
		if strings.Contains(plain.stdout+plain.stderr, "cippus") {
			t.Errorf("%q without a terminal: got %+v", args, plain)
		}
		e.tty = true
		got := call(e, args...)
		if !strings.HasSuffix(got.stderr, renamed+"\n") || got.stdout != plain.stdout || got.code != plain.code {
			t.Errorf("%q in a terminal: got %+v, without %+v", args, got, plain)
		}
	}
}

func TestTheHookAddsNothingToItsAnswer(t *testing.T) {
	e, root := setup(t)
	e.tty = true
	r := fire(e, root, "PreToolUse", "c", "Bash", map[string]any{"command": "cat .env"}, nil)
	if !strings.Contains(r.stdout, "deny") || strings.Contains(r.stdout+r.stderr, "cippus") {
		t.Errorf("got %+v", r)
	}
}

// Every copy of the last version points there.
func TestTheMoveGuideExists(t *testing.T) {
	_, file, _ := strings.Cut(moveGuide, "/blob/main/")
	if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(file))); file == "" || err != nil {
		t.Errorf("%s leads nowhere: %v", moveGuide, err)
	}
}
