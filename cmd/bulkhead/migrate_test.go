package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
)

const legacyHookCmd = `sh -c 'exec secret-guard hook --host claude'`

// A project secret-guard set up for both hosts, with its configs.
func legacyProject(t *testing.T) (env, string) {
	t.Helper()
	e, root := setup(t)
	e.cwd = root
	writeFile(t, root, ".claude/settings.json", `{"permissions":{"deny":["Read(**/.env)","Edit(**/.env)","Bash(rm -rf:*)"]},`+
		`"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"`+legacyHookCmd+`"}]}],`+
		`"PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"`+legacyHookCmd+`"}]}]}}`)
	writeFile(t, root, ".codex/config.toml", "# >>> secret-guard: managed block, edits are overwritten >>>\n"+
		"default_permissions = \"secret-guard\"\n\n[permissions.secret-guard]\nextends = \":workspace\"\n"+
		"# <<< secret-guard <<<\n\nmodel = \"o4\"\n")
	writeFile(t, root, ".codex/hooks.json", `{"hooks":{"PreToolUse":[{"matcher":"^(Bash|apply_patch)$","hooks":[{"type":"command","command":"exec secret-guard hook --host codex"}]}]}}`)
	writeFile(t, root, ".sorokin-skills.toml", "[secret_guard]\nprotect = [\"config/vault.dat\"]\nallow = [\".env.ci\"]\n")
	writeFile(t, e.home, ".config/sorokin-skills/config.toml", "[commit_message]\noutput = \"command\"\n\n[secret_guard]\nrules_update = \"install\"\n")
	return e, root
}

// The protection must not get lost because .bulkhead.toml came first.
func TestRulesOfSecretGuardAreNamedWhenBulkheadConfigCameFirst(t *testing.T) {
	e, root := legacyProject(t)
	if r := call(e, "protect", "other.dat"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	for _, cmd := range [][]string{{"doctor"}, {"install", "--host", "claude"}, {"doctor"}} {
		if r := call(e, cmd...); !strings.Contains(r.stdout, `protect ["config/vault.dat"]`) {
			t.Errorf("%v names the rule that was not moved: %s", cmd, r.stdout)
		}
	}
	writeFile(t, root, ".bulkhead.toml", "[secrets]\nprotect = [\"other.dat\", \"config/vault.dat\"]\n")
	globalConfig(t, e, "[secrets]\nallow = [\""+filepath.ToSlash(root)+"/**/.env.ci\"]\n")
	r := call(e, "doctor")
	if strings.Contains(r.stdout, "vault.dat\"]") || !strings.Contains(flat(r.stdout), "remove the old file") {
		t.Errorf("only now may the old file go: %s", r.stdout)
	}
}

func TestInstallChecksTheHostBeforeItWrites(t *testing.T) {
	for _, args := range [][]string{
		{"install"}, // no host on this computer
		{"install", "--host", "nope"},
		{"install", "claude"},
		{"install", "--host", "claude", "codex"},
		{"install", "--host", "claude", "--host", "codex"},
	} {
		e, root := legacyProject(t)
		e = withHosts(t, e)
		if r := call(e, args...); r.code != 2 {
			t.Errorf("%v: got %+v", args, r)
		}
		for _, p := range []string{config.UserPath(e.home), config.ProjectPath(root)} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%v wrote %s", args, p)
			}
		}
	}
}

func TestDoctorPrintsAnInstallCommandThatWorks(t *testing.T) {
	e, root := legacyProject(t)
	r := call(e, "doctor")
	_, rest, ok := strings.Cut(flat(r.stdout), "does not read it -> to move its settings: bulkhead ")
	if !ok {
		t.Fatalf("got %s", r.stdout)
	}
	args := strings.Fields(rest)[:3]
	if r := call(e, args...); r.code != 0 || !strings.Contains(r.stdout, "moved the project's") {
		t.Errorf("%v: got %+v", args, r)
	}

	// Another tool's file is not secret-guard's.
	writeFile(t, root, ".sorokin-skills.toml", "[commit_message]\noutput = \"text\"\n")
	if r := call(e, "doctor"); strings.Contains(flat(r.stdout), ".sorokin-skills.toml") {
		t.Errorf("no [secret_guard] section, nothing to say: %s", r.stdout)
	}
}

func TestInstallReplacesSecretGuard(t *testing.T) {
	e, root := legacyProject(t)
	if r := call(e, "doctor"); !strings.Contains(flat(r.stdout), "secret-guard hooks are still in") || !strings.Contains(flat(r.stdout), "secret-guard is still set up in .codex/") {
		t.Errorf("doctor sees secret-guard before: %s", r.stdout)
	}
	r := call(e, "install", "--host", "claude")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	for _, want := range []string{"moved your secret-guard settings", "moved the project's secret-guard settings", "not moved", "/**/.env.ci"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("install says %q: %s", want, r.stdout)
		}
	}
	if r := call(e, "install", "--host", "codex", "--strict"); r.code != 0 {
		t.Fatalf("got %+v", r)
	}

	settings := read(t, filepath.Join(root, ".claude/settings.json"))
	if strings.Contains(settings, "secret-guard") || !strings.Contains(settings, "bulkhead hook") || !strings.Contains(settings, "Bash(rm -rf:*)") {
		t.Errorf("secret-guard hooks are replaced, the person's rules stay: %s", settings)
	}
	if !strings.Contains(settings, "Read(/config/vault.dat)") {
		t.Errorf("the moved project rule is in: %s", settings)
	}
	codexConfig := read(t, filepath.Join(root, ".codex/config.toml"))
	if strings.Contains(codexConfig, "secret-guard") || strings.Count(codexConfig, "default_permissions") != 1 || !strings.Contains(codexConfig, `model = "o4"`) {
		t.Errorf("one profile, bulkhead's, and the rest of the file: %s", codexConfig)
	}
	if hooks := read(t, filepath.Join(root, ".codex/hooks.json")); strings.Contains(hooks, "secret-guard") {
		t.Errorf("codex hooks are replaced: %s", hooks)
	}
	if cfg := read(t, config.UserPath(e.home)); !strings.Contains(cfg, `rules_update = "install"`) {
		t.Errorf("the user setting moved: %s", cfg)
	}
	if old := read(t, filepath.Join(root, ".sorokin-skills.toml")); !strings.Contains(old, "secret_guard") {
		t.Error("the old project file stays")
	}

	r = call(e, "doctor")
	if strings.Contains(flat(r.stdout), "secret-guard hooks are still") || strings.Contains(flat(r.stdout), "still set up in .codex/") {
		t.Errorf("nothing of secret-guard is left in the hosts: %s", r.stdout)
	}
	if !strings.Contains(flat(r.stdout), ".sorokin-skills.toml is no longer read") {
		t.Errorf("doctor points at the old file: %s", r.stdout)
	}

	// Rules secret-guard wrote are bulkhead's now: dropping one from the
	// config removes it.
	globalConfig(t, e, "rules_update = \"install\"\n\n[secrets]\nallow = [\".env\"]\n")
	call(e, "install", "--host", "claude")
	if s := read(t, filepath.Join(root, ".claude/settings.json")); strings.Contains(s, "Read(**/.env)") {
		t.Errorf("an adopted rule goes when the config opens the file: %s", s)
	}
}
