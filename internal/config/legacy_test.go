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
	before, _ := os.ReadFile(UserPath(home))
	write(t, LegacyUserPath(home), "[secret_guard]\nprotect = [\"x\"]\n")
	if _, err := MigrateUser(home); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(UserPath(home)); string(after) != string(before) {
		t.Error("it moves once: an existing bulkhead config is never overwritten")
	}
}

func TestRulesLeftInTheOldFilesAreNamed(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "app")
	write(t, LegacyUserPath(home), "[secret_guard]\nprotect = [\"~/vault/**\", \"~/kept\"]\nallow = [\"u.env\"]\nuse_defaults = false\n")
	write(t, UserPath(home), "[secrets]\nprotect = [\"~/kept\"]\n")
	write(t, LegacyProjectPath(root), "[secret_guard]\nprotect = [\"a.dat\", \"b.dat\", \"c/d.dat\"]\nreadonly = [\"policy.yml\"]\n")
	write(t, ProjectPath(root), "[secrets]\nprotect = [\"b.dat\"]\n")

	check := func(migrate func() ([]string, error), want, not []string) {
		t.Helper()
		lines, err := migrate()
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(lines, "\n")
		for _, w := range want {
			if !strings.Contains(all, w) {
				t.Errorf("want %s in: %s", w, all)
			}
		}
		for _, n := range not {
			if strings.Contains(all, n) {
				t.Errorf("%s is in the new config, yet named: %s", n, all)
			}
		}
	}
	user := func() ([]string, error) { return MigrateUser(home) }
	project := func() ([]string, error) { return MigrateProject(home, root) }
	check(user, []string{`protect ["~/vault/**"]`, `allow ["u.env"]`, "use_defaults = false"}, []string{"~/kept"})
	check(project, []string{`protect ["a.dat", "c/d.dat"]`, `readonly ["policy.yml"]`}, []string{"b.dat"})
	// They are named every time, until the new configs have them.
	check(project, []string{`protect ["a.dat", "c/d.dat"]`}, nil)

	write(t, UserPath(home), "[secrets]\nuse_defaults = false\nprotect = [\"~/kept\", \"~/vault/**\", \"~/app/c/d.dat\"]\nallow = [\"u.env\"]\n")
	write(t, ProjectPath(root), "[secrets]\nprotect = [\"a.dat\", \"b.dat\"]\nreadonly = [\"policy.yml\"]\n")
	for _, migrate := range []func() ([]string, error){user, project} {
		if lines, err := migrate(); err != nil || len(lines) != 0 {
			t.Errorf("nothing is left: %v %v", lines, err)
		}
	}
}

func TestAdviceOnAllowGoesOnceItIsFollowed(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "app")
	write(t, LegacyProjectPath(root), "[secret_guard]\nallow = [\".env.ci\"]\n")
	if lines, _ := MigrateProject(home, root); len(lines) != 1 {
		t.Fatalf("got %v", lines)
	}
	write(t, UserPath(home), "[secrets]\nallow = [\"~/app/**/.env.ci\"]\n")
	if lines, _ := MigrateProject(home, root); len(lines) != 0 {
		t.Errorf("got %v", lines)
	}
}

func TestAdviceOnUseDefaultsGivesTheLineToAdd(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "app")
	write(t, LegacyProjectPath(root), "[secret_guard]\nuse_defaults = false\n")
	lines, err := MigrateProject(home, root)
	if err != nil || len(lines) != 1 {
		t.Fatalf("got %v %v", lines, err)
	}
	if want := "add to [secrets] in " + UserPath(home) + ": use_defaults = false"; !strings.HasSuffix(lines[0], want) {
		t.Errorf("the line to paste comes last, want %q: %s", want, lines[0])
	}
	if !strings.Contains(lines[0], "every project") {
		t.Errorf("it cannot be bound to one project, and the advice says so: %s", lines[0])
	}
	write(t, UserPath(home), "[secrets]\nuse_defaults = false\n")
	if lines, err := MigrateProject(home, root); err != nil || len(lines) != 0 {
		t.Errorf("followed advice goes: %v %v", lines, err)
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
