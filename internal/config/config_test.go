package config

import (
	"os"
	"path/filepath"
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

func TestLoadMergesGlobalAndProject(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, filepath.Join(home, ".config/sorokin-skills/config.toml"), `
[commit_message]
output = "text"

[secret_guard]
protect = ["~/work/*.key"]
`)
	write(t, filepath.Join(root, ".sorokin-skills.toml"), `
[secret_guard]
protect = ["deploy/*.json"]
allow = [".env.ci"]
`)
	cfg, err := Load(home, root)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UseDefaults {
		t.Error("defaults are on unless turned off")
	}
	assertHas(t, cfg.Protect, Entry{"~/work/*.key", GlobalSource})
	assertHas(t, cfg.Protect, Entry{"deploy/*.json", ProjectSource})
	assertHas(t, cfg.Allow, Entry{".env.ci", ProjectSource})
}

func TestReadonlyListsAddUp(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, filepath.Join(home, ".config/sorokin-skills/config.toml"), "[secret_guard]\nreadonly = [\"~/.config/tele/config.yml\"]\n")
	write(t, filepath.Join(root, ".sorokin-skills.toml"), "[secret_guard]\nreadonly = [\"deploy/policy.json\"]\nuse_defaults = false\n")
	cfg, err := Load(home, root)
	if err != nil {
		t.Fatal(err)
	}
	assertHas(t, cfg.Readonly, Entry{"~/.config/tele/config.yml", GlobalSource})
	assertHas(t, cfg.Readonly, Entry{"deploy/policy.json", ProjectSource})
}

func TestMissingFilesGiveDefaultsOnly(t *testing.T) {
	cfg, err := Load(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UseDefaults || len(cfg.Protect) != 0 || len(cfg.Allow) != 0 {
		t.Errorf("got %+v", cfg)
	}
}

func TestProjectCanTurnDefaultsOff(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, ".sorokin-skills.toml"), "[secret_guard]\nuse_defaults = false\n")
	cfg, err := Load(home, root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UseDefaults {
		t.Error("project turned defaults off")
	}
}

func TestBrokenTOMLIsAnError(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, ".sorokin-skills.toml"), "[secret_guard\n")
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
