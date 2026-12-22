package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAddPatternKeepsTheRestOfTheFile(t *testing.T) {
	for name, tc := range map[string]struct{ before, want string }{
		"no file": {"", "[secrets]\nprotect = [\"vault.dat\"]\n"},
		"no section": {
			"rules_update = \"install\"\n",
			"rules_update = \"install\"\n\n[secrets]\nprotect = [\"vault.dat\"]\n",
		},
		"section without the key": {
			"[secrets]\n# mine\nreadonly = [\"x\"]\n\n[codex]\nask = \"deny\"\n",
			"[secrets]\nprotect = [\"vault.dat\"]\n# mine\nreadonly = [\"x\"]\n\n[codex]\nask = \"deny\"\n",
		},
		"one-line list": {
			"[secrets]\nprotect = [\"a\"] # note\nreadonly = []\n",
			"[secrets]\nprotect = [\"a\", \"vault.dat\"]\nreadonly = []\n",
		},
		"multi-line list": {
			"[secrets]\nprotect = [\n  \"a\", # first\n  \"[b]\",\n]\n[codex]\nask = \"deny\"\n",
			"[secrets]\nprotect = [\"a\", \"[b]\", \"vault.dat\"]\n[codex]\nask = \"deny\"\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".bulkhead.toml")
			if tc.before != "" {
				write(t, path, tc.before)
			}
			added, err := AddPattern(path, KeyProtect, "vault.dat")
			if err != nil || !added {
				t.Fatalf("added %v err %v", added, err)
			}
			data, _ := os.ReadFile(path)
			if string(data) != tc.want {
				t.Errorf("got\n%s\nwant\n%s", data, tc.want)
			}
			if again, _ := AddPattern(path, KeyProtect, "vault.dat"); again {
				t.Error("a second add changes nothing")
			}
		})
	}
}

func TestRemovePattern(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bulkhead.toml")
	write(t, path, "[secrets]\nprotect = [\"a\", \"vault.dat\"]\nreadonly = [\"vault.dat\"]\n")
	removed, err := RemovePattern(path, KeyProtect, "vault.dat")
	if err != nil || !removed {
		t.Fatalf("removed %v err %v", removed, err)
	}
	if removed, _ := RemovePattern(path, KeyReadonly, "vault.dat"); !removed {
		t.Fatal("removes from readonly too")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "[secrets]\nprotect = [\"a\"]\n" {
		t.Errorf("an emptied list goes away: %q", data)
	}
	if removed, _ := RemovePattern(path, KeyProtect, "nope"); removed {
		t.Error("nothing to remove")
	}
}
