package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMigrateUserTakesOnlyTheSecretGuardSection(t *testing.T) {
	home := t.TempDir()
	write(t, LegacyUserPath(home), "[commit_message]\noutput = \"command\"\n\n[secret_guard]\nrules_update = \"install\"\nreadonly = [\"~/.config/tele/config.yml\"]\nallow = [\".env.ci\"]\n")
	lines, err := MigrateUser(home)
	if err != nil || len(lines) != 1 {
		t.Fatalf("%v %v", lines, err)
	}
	cfg, err := Load(home, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesUpdate != RulesInstall || !cfg.UserRulesUpdateSet || len(cfg.Readonly) != 1 || len(cfg.Allow) != 1 {
		t.Errorf("got %+v", cfg)
	}
	if data, _ := os.ReadFile(LegacyUserPath(home)); !strings.Contains(string(data), "[commit_message]") {
		t.Error("the old file stays")
	}
	write(t, LegacyUserPath(home), "[secret_guard]\nprotect = [\"x\"]\n")
	if lines, _ := MigrateUser(home); lines != nil {
		t.Error("it moves once: an existing bulkhead config is never overwritten")
	}
}

func TestMigrateProjectLeavesWeakeningOut(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "work", "app")
	write(t, LegacyProjectPath(root), "[secret_guard]\nprotect = [\"deploy/*.json\"]\nreadonly = [\"policy.yml\"]\nallow = [\"deploy/schema.json\", \".env.ci\"]\nuse_defaults = false\nrules_update = \"report\"\n")
	lines, err := MigrateProject(home, root)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(t.TempDir(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Protect) != 1 || len(cfg.Readonly) != 1 || len(cfg.Allow) != 0 || !cfg.UseDefaults || len(cfg.Ignored) != 0 || cfg.RulesUpdate != RulesReport {
		t.Errorf("only what tightens moves: %+v", cfg)
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{`"~/work/app/deploy/schema.json"`, `"~/work/app/**/.env.ci"`, "use_defaults = false"} {
		if !strings.Contains(all, want) {
			t.Errorf("the advice names %s: %s", want, all)
		}
	}
}

func TestMigrateWithoutOldConfigDoesNothing(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, LegacyUserPath(home), "[commit_message]\noutput = \"text\"\n")
	for _, f := range []func() ([]string, error){
		func() ([]string, error) { return MigrateUser(home) },
		func() ([]string, error) { return MigrateProject(home, root) },
	} {
		if lines, err := f(); err != nil || lines != nil {
			t.Errorf("%v %v", lines, err)
		}
	}
	if _, err := os.Stat(UserPath(home)); err == nil {
		t.Error("no bulkhead config is created from nothing")
	}
}

func TestBoundTo(t *testing.T) {
	got := []string{
		boundTo("/h", "/h/p", "a/b.json"),
		boundTo("/h", "/h/p", ".env.ci"),
		boundTo("/h", "/h/p", "~/x"),
		boundTo("/h", "/srv/p", "a/b"),
	}
	want := []string{"~/p/a/b.json", "~/p/**/.env.ci", "~/x", "/srv/p/a/b"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}
