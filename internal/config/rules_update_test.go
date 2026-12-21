package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesUpdateProjectWins(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, GlobalPath(home), "[secrets]\nrules_update = \"install\"\n")
	cfg, err := Load(home, root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesUpdate != RulesInstall || !cfg.GlobalRulesUpdateSet {
		t.Errorf("global value: %+v", cfg)
	}
	write(t, ProjectPath(root), "[secrets]\nrules_update = \"report\"\n")
	if cfg, _ = Load(home, root); cfg.RulesUpdate != RulesReport {
		t.Errorf("the project overrides the global value: %+v", cfg)
	}
}

func TestRulesUpdateDefaultsToReport(t *testing.T) {
	cfg, err := Load(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesUpdate != RulesReport || cfg.GlobalRulesUpdateSet {
		t.Errorf("got %+v", cfg)
	}
}

func TestRulesUpdateRejectsUnknownValue(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	write(t, GlobalPath(home), "[secrets]\nrules_update = \"always\"\n")
	if _, err := Load(home, root); err == nil || !strings.Contains(err.Error(), "rules_update") {
		t.Errorf("an unknown value is an error naming the key: %v", err)
	}
}

func TestSaveRulesUpdateKeepsTheRestOfTheFile(t *testing.T) {
	for name, tc := range map[string]struct{ before, want string }{
		"no file": {"", "[secrets]\nrules_update = \"install\"\n"},
		"no section": {
			"# mine\n[commit_message]\noutput = \"command\"\n",
			"# mine\n[commit_message]\noutput = \"command\"\n\n[secrets]\nrules_update = \"install\"\n",
		},
		"no trailing newline": {
			"[commit_message]\noutput = \"command\"",
			"[commit_message]\noutput = \"command\"\n\n[secrets]\nrules_update = \"install\"\n",
		},
		"section without the key": {
			"[secrets]\nreadonly = [\"~/x\"]\n\n[commit_message]\noutput = \"text\"\n",
			"[secrets]\nrules_update = \"install\"\nreadonly = [\"~/x\"]\n\n[commit_message]\noutput = \"text\"\n",
		},
		"key already there": {
			"[commit_message]\nrules_update = \"keep\"\n[secrets]\n# note\nrules_update = \"report\" # old\nreadonly = []\n",
			"[commit_message]\nrules_update = \"keep\"\n[secrets]\n# note\nrules_update = \"install\"\nreadonly = []\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			path := GlobalPath(home)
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
