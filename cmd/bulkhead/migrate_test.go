package main

import (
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

func TestInstallReplacesSecretGuard(t *testing.T) {
	e, root := legacyProject(t)
	if r := call(e, "doctor"); !strings.Contains(r.stdout, "secret-guard hooks are still in") || !strings.Contains(r.stdout, "secret-guard is still set up in .codex/") {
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
	if strings.Contains(r.stdout, "secret-guard hooks are still") || strings.Contains(r.stdout, "still set up in .codex/") {
		t.Errorf("nothing of secret-guard is left in the hosts: %s", r.stdout)
	}
	if !strings.Contains(r.stdout, ".sorokin-skills.toml is no longer read") {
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
