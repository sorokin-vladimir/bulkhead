package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesUpdateProjectWins(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, UserPath(home), "rules_update = \"install\"\n")
	cfg, err := Load(home, root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesUpdate != RulesInstall || !cfg.UserRulesUpdateSet {
		t.Errorf("user value: %+v", cfg)
	}
	write(t, ProjectPath(root), "rules_update = \"report\"\n")
	if cfg, _ = Load(home, root); cfg.RulesUpdate != RulesReport || len(cfg.Ignored) != 0 {
		t.Errorf("the project chooses for itself, which weakens nothing: %+v", cfg)
	}
}

func TestRulesUpdateDefaultsToReport(t *testing.T) {
	cfg, err := Load(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesUpdate != RulesReport || cfg.UserRulesUpdateSet {
		t.Errorf("got %+v", cfg)
	}
}

func TestRulesUpdateRejectsUnknownValue(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, UserPath(home), "rules_update = \"always\"\n")
	if _, err := Load(home, root); err == nil || !strings.Contains(err.Error(), "rules_update") {
		t.Errorf("an unknown value is an error naming the key: %v", err)
	}
}

func TestSaveRulesUpdateKeepsTheRestOfTheFile(t *testing.T) {
	for name, tc := range map[string]struct{ before, want string }{
		"no file": {"", "rules_update = \"install\"\n"},
		"sections only": {
			"# mine\n[secrets]\nreadonly = [\"~/x\"]\n",
			"rules_update = \"install\"\n# mine\n[secrets]\nreadonly = [\"~/x\"]\n",
		},
		"section first": {
			"[secrets]\nreadonly = [\"~/x\"]",
			"rules_update = \"install\"\n\n[secrets]\nreadonly = [\"~/x\"]",
		},
		"key already there": {
			"# note\nrules_update = \"report\" # old\n\n[secrets]\nreadonly = []\n",
			"# note\nrules_update = \"install\"\n\n[secrets]\nreadonly = []\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			path := UserPath(home)
			if tc.before != "" {
				write(t, path, tc.before)
			}
			got, err := SaveRulesUpdate(home, RulesInstall)
			if err != nil || got != path {
				t.Fatalf("path %q err %v", got, err)
			}
			data, _ := os.ReadFile(path)
			if string(data) != tc.want {
				t.Errorf("got\n%s\nwant\n%s", data, tc.want)
			}
			if cfg, err := Load(home, t.TempDir()); err != nil || cfg.RulesUpdate != RulesInstall {
				t.Errorf("the saved file loads: %+v %v", cfg, err)
			}
		})
	}
}

func TestSaveRulesUpdateCreatesTheFolder(t *testing.T) {
	home := t.TempDir()
	if _, err := SaveRulesUpdate(home, RulesReport); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "bulkhead", "config.toml")); err != nil {
		t.Error(err)
	}
}
