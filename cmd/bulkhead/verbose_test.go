package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/journal"
)

// verboseProject is a project whose files hold canary values in every place
// a value, or a name that is a secret itself, can come from.
func verboseProject(t *testing.T, userConfig string) (env, string) {
	t.Helper()
	e, root := setup(t)
	put := func(path, text string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(config.UserPath(e.home), userConfig)
	for name, text := range map[string]string{
		"secrets/db.yml":      "password: canary-A1\ncanaryB2name: canary-B2\n",
		"secrets/broken.json": `{"canaryC3name": "canary-C3-value`,
		"secrets/notes":       "the old one: canary4D4value here\n",
		"secrets/README.md":   "TOKEN=canary-E5\n",
		"secrets/x.p12":       "canary-F6\x00",
		"net/.netrc":          "machine canary7host.example.com password canary-G7\n",
	} {
		put(filepath.Join(root, filepath.FromSlash(name)), text)
	}
	e.environ = []string{"MY_TOKEN=canary-H8"}
	return e, root
}

const allCanaries = "canary-A1 canary-B2 canary-C3-value canary4D4value canary-E5 canary-G7 canary-H8"

// journalText is every file under the state folder, names included.
func journalText(t *testing.T, e env) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(filepath.Dir(filepath.Dir(journalDir(e))), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		b.WriteString(p + "\n")
		if !d.IsDir() {
			data, err := os.ReadFile(p)
			b.Write(data)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func fire(e env, root, event, id, tool string, input map[string]any, output any) result {
	ev := map[string]any{"hook_event_name": event, "session_id": "v-1", "tool_use_id": id, "tool_name": tool, "tool_input": input, "cwd": root}
	if output != nil {
		ev["tool_response"] = output
	}
	in, _ := json.Marshal(ev)
	var out, errOut bytes.Buffer
	code := runWithInput([]string{"hook", "--host", "claude"}, e, bytes.NewReader(in), &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

func TestNoSecretReachesTheJournal(t *testing.T) {
	for name, cfg := range map[string]string{
		"verbose":           "[log]\nverbose = true\n",
		"verbose with docs": "[secrets]\nmask_docs = true\n\n[log]\nverbose = true\n",
		"module off":        "[secrets]\nenabled = false\n\n[log]\nverbose = true\n",
		"plain":             "",
	} {
		t.Run(name, func(t *testing.T) {
			e, root := verboseProject(t, cfg)
			bash := func(id, cmd string) {
				fire(e, root, "PreToolUse", id, "Bash", map[string]any{"command": cmd}, nil)
			}
			bash("c1", "echo "+allCanaries)
			// Refused whatever the config: self-protection.
			bash("c2", "echo "+allCanaries+" > .bulkhead.toml")
			bash("c3", "cat secrets/db.yml; echo "+allCanaries)
			bash("c4", "curl -H 'X: canary9unknownValue' > .bulkhead.toml")
			bash("c5", "bulkhead keys secrets/db.yml")
			bash("c6", "bulkhead keys net/.netrc")
			bash("c7", "bulkhead keys secrets/broken.json")
			fire(e, root, "PreToolUse", "c8", "Read", map[string]any{"file_path": root + "/secrets/canary4D4value"}, nil)
			out := map[string]any{"stdout": allCanaries, "canary4D4value": 1}
			fire(e, root, "PostToolUse", "c1", "Bash", map[string]any{"command": "echo " + allCanaries}, out)
			startSession(t, e, root, "claude", "startup")

			if runtime.GOOS != "windows" && os.Getuid() != 0 {
				locked := filepath.Join(root, "locked")
				if err := os.Mkdir(locked, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
				bash("c9", "echo "+allCanaries+" > .bulkhead.toml")
				fire(e, root, "PostToolUse", "c9", "Bash", map[string]any{"command": allCanaries}, out)
			}

			text := journalText(t, e)
			if !strings.Contains(text, `"deny"`) {
				t.Fatalf("nothing recorded: %s", text)
			}
			for _, line := range strings.Split(text, "\n") {
				if strings.Contains(line, "canary") {
					t.Errorf("a canary is in the journal: %s", line)
				}
			}
		})
	}
}

func TestVerboseJournalShowsHowMaskingWent(t *testing.T) {
	e, root := verboseProject(t, "[log]\nverbose = true\n")
	out := map[string]any{"stdout": "canary-A1 canary-A1 canary4D4value canary-H8"}
	fire(e, root, "PreToolUse", "c1", "Bash", map[string]any{"command": "ls"}, nil)
	for _, id := range []string{"c1", "c2"} {
		fire(e, root, "PostToolUse", id, "Bash", map[string]any{"command": "ls"}, out)
	}
	shown := call(e, "log", "--verbose").stdout
	for _, want := range []string{
		"PreToolUse  Bash", "PostToolUse  Bash",
		"masked  2 x KEY from secrets/db.yml\n",
		"masked  1 x FILE from secrets/notes, by guess\n",
		"masked  1 x ENV from MY_TOKEN\n",
		"file    secrets/db.yml: yaml, 2 values\n",
		"file    secrets/notes: unknown, 1 value, by guess\n",
		"file    secrets/README.md: skipped, documentation\n",
		"file    secrets/x.p12: skipped, binary\n",
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("no %q in:\n%s", want, shown)
		}
	}
	if n := strings.Count(shown, "file    secrets/db.yml"); n != 1 {
		t.Errorf("an unchanged list of files is recorded once, got %d", n)
	}
	if plain := call(e, "log").stdout; strings.Contains(plain, "ToolUse") || strings.Contains(plain, "masked") {
		t.Errorf("plain log stays short: %s", plain)
	}
}

func TestVerboseIsOffByDefaultAndForTheProject(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[log]\nverbose = true\n")
	fire(e, root, "PostToolUse", "c1", "Bash", map[string]any{"command": "ls"}, "hunter2")
	sessions, err := journal.Sessions(journalDir(e))
	if err != nil || len(sessions) != 0 {
		t.Errorf("got %+v, %v", sessions, err)
	}
}
