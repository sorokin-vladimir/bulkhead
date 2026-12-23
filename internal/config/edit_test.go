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

func TestWithoutPattern(t *testing.T) {
	const text = "[secrets]\nprotect = [\"a\", \"vault.dat\"]\nreadonly = [\"vault.dat\"]\n"
	path := filepath.Join(t.TempDir(), ".bulkhead.toml")
	write(t, path, text)
	c, keys, err := WithoutPattern(path, "vault.dat")
	if err != nil || len(keys) != 2 || c.Before != text {
		t.Fatalf("got %+v, %v, %v", c, keys, err)
	}
	if c.After != "[secrets]\nprotect = [\"a\"]\n" {
		t.Errorf("both lists lose it, and an emptied one goes away: %q", c.After)
	}
	if data, _ := os.ReadFile(path); string(data) != text {
		t.Errorf("the file stays as it is: %q", data)
	}
	if c, keys, _ := WithoutPattern(path, "nope"); len(keys) != 0 || c.Before != c.After {
		t.Error("nothing to take out")
	}
}
