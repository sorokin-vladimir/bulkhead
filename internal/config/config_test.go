package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func load(t *testing.T, user, project string) Config {
	t.Helper()
	home, root := t.TempDir(), t.TempDir()
	if user != "" {
		write(t, UserPath(home), user)
	}
	if project != "" {
		write(t, ProjectPath(root), project)
	}
	cfg, err := Load(home, root)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestLoadMergesUserAndProject(t *testing.T) {
	cfg := load(t,
		"[secrets]\nprotect = [\"~/work/*.key\"]\nallow = [\".env.ci\"]\n",
		"[secrets]\nprotect = [\"deploy/*.json\"]\n")
	if !cfg.UseDefaults || !cfg.SecretsEnabled {
		t.Error("defaults and the module are on unless turned off")
	}
	assertHas(t, cfg.Protect, Entry{"~/work/*.key", UserSource})
	assertHas(t, cfg.Protect, Entry{"deploy/*.json", ProjectSource})
	assertHas(t, cfg.Allow, Entry{".env.ci", UserSource})
	if len(cfg.Ignored) != 0 {
		t.Errorf("nothing to ignore: %+v", cfg.Ignored)
	}
}

func TestReadonlyListsAddUp(t *testing.T) {
	cfg := load(t,
		"[secrets]\nreadonly = [\"~/.config/tele/config.yml\"]\n",
		"[secrets]\nreadonly = [\"deploy/policy.json\"]\n")
	assertHas(t, cfg.Readonly, Entry{"~/.config/tele/config.yml", UserSource})
	assertHas(t, cfg.Readonly, Entry{"deploy/policy.json", ProjectSource})
}

func TestMissingFilesGiveDefaultsOnly(t *testing.T) {
	cfg := load(t, "", "")
	if !cfg.UseDefaults || len(cfg.Protect) != 0 || len(cfg.Allow) != 0 || cfg.CodexAsk != AskDeny ||
		cfg.LogMaxAgeDays != DefaultLogMaxAgeDays || cfg.LogMaxSizeMB != DefaultLogMaxSizeMB {
		t.Errorf("got %+v", cfg)
	}
}

// The project config comes with a clone of someone else's repository, so it
// must not lift the protection it is under.
func TestProjectCannotWeaken(t *testing.T) {
	cfg := load(t, "", `
[secrets]
enabled = false
use_defaults = false
allow = [".env"]
protect = ["vault.dat"]

[codex]
ask = "allow"

[log]
max_age_days = 1
`)
	if !cfg.SecretsEnabled || !cfg.UseDefaults || len(cfg.Allow) != 0 || cfg.CodexAsk != AskDeny || cfg.LogMaxAgeDays != DefaultLogMaxAgeDays {
		t.Errorf("the project weakened something: %+v", cfg)
	}
	want := []string{"secrets.enabled", "secrets.use_defaults", "secrets.allow", "codex.ask", "log"}
	if got := cfg.IgnoredKeys(); !slices.Equal(got, want) {
		t.Errorf("ignored %v, want %v", got, want)
	}
	assertHas(t, cfg.Protect, Entry{"vault.dat", ProjectSource})
}

func TestProjectMayRepeatWhatTightens(t *testing.T) {
	cfg := load(t, "", "[secrets]\nenabled = true\nuse_defaults = true\n\n[codex]\nask = \"deny\"\n")
	if len(cfg.Ignored) != 0 {
		t.Errorf("nothing here weakens: %+v", cfg.Ignored)
	}
}

func TestTheProjectMayOnlyWidenMaskNames(t *testing.T) {
	set := func(v string) string { return "[secrets]\nmask_names = \"" + v + "\"\n" }
	for _, tc := range []struct {
		user, project, want string
		ignored             int
	}{
		{"", "", NamesOutput, 0},
		{set(NamesOff), "", NamesOff, 0},
		{set(NamesAll), "", NamesAll, 0},
		{"", set(NamesAll), NamesAll, 0},
		{set(NamesOff), set(NamesOutput), NamesOutput, 0},
		{"", set(NamesOff), NamesOutput, 1},
		{set(NamesAll), set(NamesOutput), NamesAll, 1},
	} {
		cfg := load(t, tc.user, tc.project)
		if cfg.MaskNames != tc.want || len(cfg.Ignored) != tc.ignored {
			t.Errorf("user %q, project %q: got %q, ignored %+v", tc.user, tc.project, cfg.MaskNames, cfg.Ignored)
		}
	}
}

func TestOnlyTheUserConfigIgnoresFormats(t *testing.T) {
	const text = "[secrets]\nignore_formats = [\"twilio-key\"]\n"
	if cfg := load(t, text, ""); len(cfg.IgnoreFormats) != 1 || cfg.IgnoreFormats[0] != "twilio-key" || len(cfg.Ignored) != 0 {
		t.Errorf("user config: got %v, ignored %+v", cfg.IgnoreFormats, cfg.Ignored)
	}
	if cfg := load(t, "", text); len(cfg.IgnoreFormats) != 0 || len(cfg.Ignored) != 1 || cfg.Ignored[0].Key != "secrets.ignore_formats" {
		t.Errorf("project config: got %v, ignored %+v", cfg.IgnoreFormats, cfg.Ignored)
	}
}

func TestMaskDocsMayOnlyBeTurnedOnByTheProject(t *testing.T) {
	const on, off = "[secrets]\nmask_docs = true\n", "[secrets]\nmask_docs = false\n"
	for _, tc := range []struct {
		user, project string
		want          bool
		ignored       int
	}{
		{"", "", false, 0},
		{on, "", true, 0},
		{"", on, true, 0},
		{off, on, true, 0},
		{on, off, true, 1},
	} {
		cfg := load(t, tc.user, tc.project)
		if cfg.MaskDocs != tc.want || len(cfg.Ignored) != tc.ignored {
			t.Errorf("user %q, project %q: got %v, ignored %+v", tc.user, tc.project, cfg.MaskDocs, cfg.Ignored)
		}
	}
}

func TestOnlyTheUserDecidesOnMaskFailed(t *testing.T) {
	const on, off = "[secrets]\nmask_failed = true\n", "[secrets]\nmask_failed = false\n"
	for _, tc := range []struct {
		user, project string
		want          bool
		ignored       int
	}{
		{"", "", true, 0},
		{off, "", false, 0},
		{"", off, true, 1},
		{off, on, false, 1},
	} {
		cfg := load(t, tc.user, tc.project)
		if cfg.MaskFailed != tc.want || len(cfg.Ignored) != tc.ignored {
			t.Errorf("user %q, project %q: got %v, ignored %+v", tc.user, tc.project, cfg.MaskFailed, cfg.Ignored)
		}
	}
}

func TestUserMayWeaken(t *testing.T) {
	cfg := load(t, "[secrets]\nenabled = false\nuse_defaults = false\n\n[codex]\nask = \"allow\"\n\n[log]\nmax_age_days = 7\nmax_size_mb = 5\n", "")
	if cfg.SecretsEnabled || cfg.UseDefaults || cfg.CodexAsk != AskAllow || cfg.LogMaxAgeDays != 7 || cfg.LogMaxSizeMB != 5 {
		t.Errorf("got %+v", cfg)
	}
}

func TestUnknownKeyIsAnError(t *testing.T) {
	for _, text := range []string{
		"[secrets]\nprotcet = [\"vault.dat\"]\n",
		"[secret]\nprotect = [\"vault.dat\"]\n",
		"[secrets]\nrules_update = \"install\"\n",
	} {
		home, root := t.TempDir(), t.TempDir()
		write(t, ProjectPath(root), text)
		if _, err := Load(home, root); err == nil || !strings.Contains(err.Error(), "unknown key") {
			t.Errorf("%q: a typo must not pass silently: %v", text, err)
		}
	}
}

func TestBadValuesAreErrors(t *testing.T) {
	for _, text := range []string{
		"[codex]\nask = \"maybe\"\n",
		"[log]\nmax_size_mb = 0\n",
	} {
		home, root := t.TempDir(), t.TempDir()
		write(t, UserPath(home), text)
		if _, err := Load(home, root); err == nil {
			t.Errorf("%q must be an error", text)
		}
	}
}

func TestBrokenTOMLIsAnError(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, ".bulkhead.toml"), "[secrets\n")
	if _, err := Load(home, root); err == nil {
		t.Error("a broken config must not silently fall back to defaults")
	}
}

func assertHas(t *testing.T, entries []Entry, want Entry) {
	t.Helper()
	for _, e := range entries {
		if e == want {
			return
		}
	}
	t.Errorf("%+v not in %+v", want, entries)
}
