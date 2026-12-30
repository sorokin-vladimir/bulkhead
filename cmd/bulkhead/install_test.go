package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func read(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestInstallClaudeWritesProjectSettings(t *testing.T) {
	e, root := setup(t)
	r := call(e, "install", "--host", "claude")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	s := read(t, filepath.Join(root, ".claude/settings.json"))
	for _, want := range []string{`"Read(**/.env)"`, `"Edit(**/.bulkhead.toml)"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
	if !strings.Contains(r.stdout, ".claude/settings.json") {
		t.Errorf("report names the file: %q", r.stdout)
	}
}

func TestInstallClaudeDefaultKeepsSandboxOff(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	if s := read(t, filepath.Join(root, ".claude/settings.json")); strings.Contains(s, "sandbox") {
		t.Errorf("the default level must not touch the sandbox:\n%s", s)
	}
}

func TestInstallClaudeStrictTurnsSandboxOn(t *testing.T) {
	e, root := setup(t)
	r := call(e, "install", "--host", "claude", "--strict")
	if r.code != 0 || !strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), `"enabled": true`) {
		t.Errorf("got %+v", r)
	}
}

func TestInstallCodexDefaultSkipsFullAccess(t *testing.T) {
	e, root := setup(t)
	if err := os.WriteFile(filepath.Join(e.codexHome, "config.toml"), []byte("sandbox_mode = \"danger-full-access\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := call(e, "install", "--host", "codex")
	if r.code != 0 || !strings.Contains(r.stdout, "without a sandbox") {
		t.Errorf("got %+v", r)
	}
	if _, err := os.Stat(filepath.Join(root, ".codex/config.toml")); err == nil {
		t.Error("the default level must not switch a full-access user to the sandbox")
	}
	if r := call(e, "install", "--host", "codex", "--strict"); r.code != 0 {
		t.Errorf("strict writes the profile anyway: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(root, ".codex/config.toml")); err != nil {
		t.Error("strict must write the profile")
	}
}

func TestInstallTwiceReportsNoChange(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--host", "claude")
	r := call(e, "install", "--host", "claude")
	if r.code != 0 || !strings.Contains(r.stdout, "up to date") {
		t.Errorf("got %+v", r)
	}
}

func TestInstallDryRunWritesNothing(t *testing.T) {
	e, root := setup(t)
	r := call(e, "install", "--host", "codex", "--dry-run")
	if r.code != 0 || !strings.Contains(r.stdout, "default_permissions") {
		t.Fatalf("got %+v", r)
	}
	if _, err := os.Stat(filepath.Join(root, ".codex/config.toml")); err == nil {
		t.Error("dry run must not write")
	}
}

func TestInstallCodexExplainsMissingTrust(t *testing.T) {
	e, root := setup(t)
	r := call(e, "install", "--host", "codex")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".codex/config.toml")), `"**/.env" = "deny"`) {
		t.Error("profile not written")
	}
	if !strings.Contains(r.stdout, "not trusted") || !strings.Contains(r.stdout, "global") {
		t.Errorf("must explain what missing trust means: %q", r.stdout)
	}
}

func TestInstallCodexTrustedProjectHasNoWarning(t *testing.T) {
	e, root := setup(t)
	trust := "[projects." + quote(root) + "]\ntrust_level = \"trusted\"\n"
	if err := os.WriteFile(filepath.Join(e.codexHome, "config.toml"), []byte(trust), 0o600); err != nil {
		t.Fatal(err)
	}
	r := call(e, "install", "--host", "codex")
	if r.code != 0 || strings.Contains(r.stdout, "not trusted") {
		t.Errorf("got %+v", r)
	}
}

func TestInstallReportsSkippedHomePatternsForCodex(t *testing.T) {
	e, _ := setup(t)
	r := call(e, "install", "--host", "codex", "--dry-run")
	if !strings.Contains(r.stdout, "~/.aws/credentials") {
		t.Errorf("home patterns left out of the project profile are listed: %q", r.stdout)
	}
}

// Codex refuses the whole config over one read entry with a glob.
func TestInstallCodexLeavesReadonlyGlobsToTheHook(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.toml\", \"*.lock\", \"deploy/*.json\", \"ci/{a,b}*.yml\", \"infra/**\"]\n")
	r := call(e, "install", "--host", "codex")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	var cfg struct {
		Permissions map[string]struct {
			Filesystem map[string]map[string]string `toml:"filesystem"`
		} `toml:"permissions"`
	}
	if _, err := toml.Decode(read(t, filepath.Join(root, ".codex/config.toml")), &cfg); err != nil {
		t.Fatal(err)
	}
	profile := cfg.Permissions["bulkhead"].Filesystem[":workspace_roots"]
	for path, access := range profile {
		if access == "read" && strings.ContainsAny(path, "*?[{") {
			t.Errorf("Codex takes read access only for an exact path: %q", path)
		}
	}
	for _, path := range []string{"policy.toml", "infra", ".bulkhead.toml"} {
		if profile[path] != "read" {
			t.Errorf("%s stays read-only in the profile, got %q", path, profile[path])
		}
	}
	doctor := call(e, "doctor").stdout
	for _, glob := range []string{"**/policy.toml", "**/*.lock", "deploy/*.json", "ci/a*.yml", "ci/b*.yml"} {
		if !strings.Contains(r.stdout, glob) {
			t.Errorf("install names %s, which only the hook holds: %q", glob, r.stdout)
		}
		if !strings.Contains(doctor, glob) {
			t.Errorf("doctor names %s, which only the hook holds:\n%s", glob, doctor)
		}
	}
	if strings.Contains(r.stdout, "**/.bulkhead.toml") {
		t.Errorf("self-protection is not reported as left out: %q", r.stdout)
	}
}

// Both hosts take braces for a part of the name, so a rule with them would
// cover no file.
func TestInstallWritesEachBraceAlternative(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[secrets]\nprotect = [\"config/{a,b}.yml\"]\nreadonly = [\"ci/{c,d}.yml\"]\n")
	call(e, "install", "--host", "claude")
	call(e, "install", "--host", "codex")
	for file, wants := range map[string][]string{
		".claude/settings.json": {`"Read(/config/a.yml)"`, `"Edit(/config/a.yml)"`, `"Read(/config/b.yml)"`, `"Edit(/config/b.yml)"`, `"Edit(/ci/c.yml)"`, `"Edit(/ci/d.yml)"`},
		".codex/config.toml":    {`"config/a.yml" = "deny"`, `"config/b.yml" = "deny"`, `"ci/c.yml" = "read"`, `"ci/d.yml" = "read"`},
	} {
		s := read(t, filepath.Join(root, file))
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Errorf("%s: missing %s", file, want)
			}
		}
		if strings.Contains(s, "{a,b}") || strings.Contains(s, "{c,d}") {
			t.Errorf("%s: a rule with braces covers no file", file)
		}
	}
}

// withHosts leaves only the named hosts on the person's computer.
func withHosts(t *testing.T, e env, names ...string) env {
	t.Helper()
	e.codexHome = filepath.Join(e.home, ".codex")
	for _, name := range names {
		if err := os.MkdirAll(filepath.Join(e.home, "."+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestInstallWithoutHostSetsUpTheHostsInUse(t *testing.T) {
	const claudeFile, codexFile = ".claude/settings.json", ".codex/hooks.json"
	for _, tc := range []struct {
		hosts      []string
		args       []string
		want, says []string
	}{
		{[]string{"claude", "codex"}, nil, []string{claudeFile, codexFile}, []string{"installed for Claude Code and Codex\n"}},
		{[]string{"claude"}, nil, []string{claudeFile}, []string{"installed for Claude Code\n", "skipped Codex", "bulkhead install --host codex"}},
		{[]string{"codex"}, nil, []string{codexFile}, []string{"installed for Codex\n", "skipped Claude Code", "bulkhead install --host claude"}},
		// The flag names the host, found or not, and nothing was skipped then.
		{[]string{"claude"}, []string{"--host", "codex"}, []string{codexFile}, []string{"installed for Codex\n"}},
		{[]string{"claude", "codex"}, []string{"--dry-run"}, nil, []string{"would install for Claude Code and Codex\n"}},
	} {
		e, root := setup(t)
		e = withHosts(t, e, tc.hosts...)
		r := call(e, append([]string{"install"}, tc.args...)...)
		if r.code != 0 {
			t.Errorf("%v %v: got %+v", tc.hosts, tc.args, r)
		}
		for _, file := range []string{claudeFile, codexFile} {
			_, err := os.Stat(filepath.Join(root, file))
			if want := slices.Contains(tc.want, file); (err == nil) != want {
				t.Errorf("%v %v: %s written = %v, want %v", tc.hosts, tc.args, file, err == nil, want)
			}
		}
		for _, s := range tc.says {
			if !strings.Contains(r.stdout, s) {
				t.Errorf("%v %v: does not say %q: %s", tc.hosts, tc.args, s, r.stdout)
			}
		}
		if slices.Contains(tc.args, "--host") && strings.Contains(r.stdout, "skipped") {
			t.Errorf("%v %v: nothing is skipped: %s", tc.hosts, tc.args, r.stdout)
		}
	}
}

// A host the project is set up for counts, also on a computer without it.
func TestInstallWithoutHostKeepsTheProjectsHosts(t *testing.T) {
	e, _ := setup(t)
	e = withHosts(t, e, "claude")
	call(e, "install", "--host", "codex")
	if r := call(e, "install"); r.code != 0 || !strings.Contains(r.stdout, "installed for Claude Code and Codex\n") {
		t.Errorf("got %+v", r)
	}
}

// The outcome does not depend on the order of the hosts.
func TestInstallGoesOnWhenOneHostFails(t *testing.T) {
	for _, tc := range []struct{ file, broken, failed, done, written string }{
		{".claude/settings.json", `{"broken": `, "Claude Code", "Codex", ".codex/hooks.json"},
		{".codex/config.toml", "sandbox_mode = \"workspace-write\"\n", "Codex", "Claude Code", ".claude/settings.json"},
	} {
		e, root := setup(t)
		e = withHosts(t, e, "claude", "codex")
		writeFile(t, root, tc.file, tc.broken)
		r := call(e, "install")
		if r.code != 2 || !strings.Contains(r.stdout, "installed for "+tc.done+"\n") || !strings.Contains(r.stdout, "not installed for "+tc.failed+": "+tc.file) {
			t.Errorf("%s: names what went in, what did not and why: %+v", tc.failed, r)
		}
		if _, err := os.Stat(filepath.Join(root, tc.written)); err != nil {
			t.Errorf("%s fails, %s is still set up: %v", tc.failed, tc.done, err)
		}
		if read(t, filepath.Join(root, tc.file)) != tc.broken {
			t.Errorf("%s stays as it was", tc.file)
		}
	}
}

func TestArgumentsWithNoMeaningAreRefused(t *testing.T) {
	e, _ := setup(t)
	for want, args := range map[string][]string{
		`"codex"`:        {"install", "--host", "claude", "codex"},
		`"claude"`:       {"install", "claude"},
		"without --host": {"install", "--host", "claude", "--host", "codex"},
		`"extra"`:        {"doctor", "extra"},
	} {
		if r := call(e, args...); r.code != 2 || !strings.Contains(r.stderr, want) {
			t.Errorf("%v: want %s, got %+v", args, want, r)
		}
	}
}

func TestInstallNeedsAKnownHost(t *testing.T) {
	e, root := setup(t)
	e = withHosts(t, e)
	if r := call(e, "install"); r.code != 2 || !strings.Contains(r.stderr, "--host claude or --host codex") {
		t.Errorf("no host found: got %+v", r)
	}
	if _, err := os.Stat(filepath.Join(root, ".claude")); err == nil {
		t.Error("no host found, so nothing is written")
	}
	if r := call(e, "install", "--host", "vim"); r.code != 2 {
		t.Errorf("got %+v", r)
	}
}

func TestInstallRefusesToClobberBrokenSettings(t *testing.T) {
	e, root := setup(t)
	p := filepath.Join(root, ".claude/settings.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"broken": `), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := call(e, "install", "--host", "claude"); r.code != 2 {
		t.Errorf("got %+v", r)
	}
	if read(t, p) != `{"broken": ` {
		t.Error("the broken file must stay as it was")
	}
}

func TestDoctorPassesAfterInstall(t *testing.T) {
	e, _ := setup(t)
	call(e, "install", "--host", "claude")
	r := call(e, "doctor")
	if r.code != 0 || !strings.Contains(r.stdout, "ok    Claude Code") {
		t.Errorf("got %+v", r)
	}
	if strings.Contains(r.stdout+r.stderr, "hunter2") {
		t.Error("doctor must never print secret values")
	}
}

func TestDoctorFailsOnStaleRules(t *testing.T) {
	e, root := setup(t)
	cfg := "[secrets]\nprotect = [\".env.*\"]\n"
	if err := os.WriteFile(filepath.Join(root, ".bulkhead.toml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env.qa"), []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	call(e, "install", "--host", "claude")
	if err := os.WriteFile(filepath.Join(root, ".env.uat"), []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := call(e, "doctor")
	if r.code != 1 || !strings.Contains(r.stdout, ".env.uat") {
		t.Errorf("got %+v", r)
	}
}

func TestInstallCodexWritesHooksEvenForFullAccess(t *testing.T) {
	e, root := setup(t)
	if err := os.WriteFile(filepath.Join(e.codexHome, "config.toml"), []byte("sandbox_mode = \"danger-full-access\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := call(e, "install", "--host", "codex")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".codex/hooks.json")), "bulkhead hook --host codex") {
		t.Error("hooks are the protection left for a full-access user")
	}
	if !strings.Contains(r.stdout, "/hooks") {
		t.Errorf("must say that Codex asks to review new hooks: %q", r.stdout)
	}
}

func TestHookCommandDeniesARead(t *testing.T) {
	e, root := setup(t)
	in := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"bash -c 'cat .env'"},"cwd":` + quote(root) + `}`
	var out, errOut strings.Builder
	code := runWithInput([]string{"hook", "--host", "claude"}, e, strings.NewReader(in), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) {
		t.Errorf("code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}

func TestHookCommandFailsClosedOnBadInput(t *testing.T) {
	e, _ := setup(t)
	var out, errOut strings.Builder
	if code := runWithInput([]string{"hook", "--host", "codex"}, e, strings.NewReader("not json"), &out, &errOut); code != 2 {
		t.Errorf("a broken event must block, got %d", code)
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }
