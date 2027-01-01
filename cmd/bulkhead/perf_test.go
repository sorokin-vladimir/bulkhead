//go:build perf

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// perfRuns is how often each case runs. The median is judged, so a few slow
// runs on a busy machine do not fail the test.
const perfRuns = 21

// perfProject is a project with plain source files and secrets files of
// several formats, some of which bulkhead may not read yet: their cost shows
// up here once it does.
func perfProject(t *testing.T, sources, secrets int) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".git/HEAD", "ref: refs/heads/main\n")
	for i := range sources {
		write(fmt.Sprintf("src/d%03d/f%05d.go", i/100, i), "package d\n")
	}
	for i := range secrets {
		v := func(n int) string { return fmt.Sprintf("perf%04dValue%02d", i, n) }
		switch i % 5 {
		case 0:
			write(fmt.Sprintf("secrets/s%04d.env", i), "A="+v(1)+"\nB="+v(2)+"\nC="+v(3)+"\n")
		case 1:
			write(fmt.Sprintf("secrets/s%04d.json", i), `{"a":"`+v(1)+`","b":{"c":"`+v(2)+`","d":["`+v(3)+`"]}}`)
		case 2:
			write(fmt.Sprintf("secrets/s%04d.yml", i), "a: "+v(1)+"\nb:\n  c: "+v(2)+"\n  d: ["+v(3)+"]\n")
		case 3:
			write(fmt.Sprintf("secrets/n%04d/.netrc", i), "machine db.example.com login app password "+v(1)+"\n")
		case 4:
			write(fmt.Sprintf("secrets/s%04d", i), "the old server, login admin "+v(1)+"\nand the new one "+v(2)+"\n")
		}
	}
	return root
}

// TestHookTime runs the built binary as a host does, one process per event,
// and fails when the median time of a case goes over its limit. The limits
// fit the author's machine: raise one only on purpose.
func TestHookTime(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "bulkhead")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home := t.TempDir()
	for name, text := range map[string]string{
		".aws/credentials":     "[default]\naws_secret_access_key = perfHome01\n",
		".kube/config":         "users:\n" + strings.Repeat("- name: dev\n  user:\n    token: perfHome02\n", 20),
		".docker/config.json":  `{"auths": {"r.example.com": {"auth": "perfHome03"}}}`,
		".config/gh/hosts.yml": "github.com:\n  oauth_token: perfHome04\n",
		".npmrc":               "//r.example.com/:_authToken=perfHome05\n",
	} {
		p := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	environ := []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=" + os.Getenv("PATH")}

	small := perfProject(t, 20, 5)
	manyFiles := perfProject(t, 20000, 5)
	manySecrets := perfProject(t, 20, 200)
	// A deletion looks at git, in a repository that is a real one. Outside the
	// folder for temporary files, as in there nothing is looked at.
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	line := "2026-01-02T03:04:05Z INFO request handled path=/api/v1/items/42 status=200 bytes=5120\n"
	big := strings.Repeat(line, 1<<20/len(line))
	long := "cd src && " + strings.Repeat(`bash -c "grep -rn 'needle' d000 | sort | uniq -c" && `, 30) + "echo done"

	event := func(name, cwd, command, output string) []byte {
		ev := map[string]any{"hook_event_name": name, "session_id": "perf", "tool_use_id": "call", "cwd": cwd,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}}
		if output != "" {
			ev["tool_response"] = map[string]any{"stdout": output, "stderr": ""}
		}
		data, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	hook := []string{"hook", "--host", "claude"}

	// A session start compares the host settings of a project that has them.
	install := exec.Command(bin, "install", "--host", "claude")
	install.Dir, install.Env = manyFiles, environ
	if out, err := install.CombinedOutput(); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	session, err := json.Marshal(map[string]any{"hook_event_name": "SessionStart", "session_id": "perf", "source": "startup", "cwd": manyFiles})
	if err != nil {
		t.Fatal(err)
	}

	// The line of a secret is looked for only once there is one.
	message, err := json.Marshal(map[string]any{"hook_event_name": "UserPromptSubmit", "session_id": "perf", "cwd": manySecrets,
		"prompt": big + "ghp_" + strings.Repeat("aB3dE6gH9", 4)})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		args  []string
		input []byte
		limit time.Duration
	}{
		{"process start", []string{"version"}, nil, 10 * time.Millisecond},
		{"pre: simple command", hook, event("PreToolUse", small, "go test ./...", ""), 10 * time.Millisecond},
		{"pre: 30 nested shells", hook, event("PreToolUse", small, long, ""), 15 * time.Millisecond},
		{"pre: rm -r inside a project", hook, event("PreToolUse", here, "rm -rf ../../internal", ""), 25 * time.Millisecond},
		{"post: short output", hook, event("PostToolUse", small, "ls", line), 10 * time.Millisecond},
		{"post: 1 MB output", hook, event("PostToolUse", small, "ls", big), 15 * time.Millisecond},
		{"post: 20000 files", hook, event("PostToolUse", manyFiles, "ls", line), 100 * time.Millisecond},
		{"session start: 20000 files", hook, session, 100 * time.Millisecond},
		{"post: 200 secrets files", hook, event("PostToolUse", manySecrets, "ls", line), 15 * time.Millisecond},
		{"post: 200 secrets files, 1 MB output", hook, event("PostToolUse", manySecrets, "ls", big), 22 * time.Millisecond},
		{"post: 200 secrets files, verbose journal", hook, event("PostToolUse", manySecrets, "ls", line), 20 * time.Millisecond},
		{"message: 200 secrets files, 1 MB, held back", hook, message, 50 * time.Millisecond},
	}
	verboseHome := t.TempDir()
	settings := filepath.Join(verboseHome, ".config", "bulkhead", "config.toml")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte("[log]\nverbose = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Printed as it goes, past the test log, which would indent it.
	const row = "  %-42s %9s %9s %9s %6s\n"
	fmt.Printf("\nHook time over %d runs, in ms\n\n"+row+"  %s\n", perfRuns,
		"case", "median", "slowest", "limit", "used", strings.Repeat("-", 79))
	ms := func(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d.Microseconds())/1000) }
	for _, c := range cases {
		var times []time.Duration
		// The first run warms the file cache and does not count.
		for i := range perfRuns + 1 {
			cmd := exec.Command(bin, c.args...)
			cmd.Env = environ
			if strings.Contains(c.name, "verbose") {
				cmd.Env = append(slices.Clone(environ), "HOME="+verboseHome, "USERPROFILE="+verboseHome)
			}
			cmd.Stdin = bytes.NewReader(c.input)
			start := time.Now()
			out, err := cmd.CombinedOutput()
			took := time.Since(start)
			if err != nil {
				t.Fatalf("%s: %v\n%s", c.name, err, out)
			}
			if i > 0 {
				times = append(times, took)
			}
		}
		slices.Sort(times)
		median := times[len(times)/2]
		used := fmt.Sprintf("%d%%", 100*median/c.limit)
		if median > c.limit {
			used = "OVER"
			t.Errorf("%s: median %s ms is over the limit of %s ms", c.name, ms(median), ms(c.limit))
		}
		fmt.Printf(row, c.name, ms(median), ms(times[len(times)-1]), ms(c.limit), used)
	}
	fmt.Println()
}
