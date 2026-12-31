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
			"[secrets]\nprotect = [\"a\", \"vault.dat\"] # note\nreadonly = []\n",
		},
		"one-line list with a comma at the end": {
			"[secrets]\nprotect = [ 'a', ]\n",
			"[secrets]\nprotect = [ 'a', \"vault.dat\", ]\n",
		},
		"empty list": {
			"[secrets]\nprotect = []\n",
			"[secrets]\nprotect = [\"vault.dat\"]\n",
		},
		"empty list with a comment": {
			"[secrets]\nprotect = [\n  # none yet ]\n]\n",
			"[secrets]\nprotect = [\n  \"vault.dat\",\n  # none yet ]\n]\n",
		},
		"multi-line list": {
			"[secrets]\nprotect = [\n  \"a\", # first\n  \"[b]\",\n]\n[codex]\nask = \"deny\"\n",
			"[secrets]\nprotect = [\n  \"a\", # first\n  \"[b]\",\n  \"vault.dat\",\n]\n[codex]\nask = \"deny\"\n",
		},
		"multi-line list without a comma at the end": {
			"[secrets]\nprotect = [\n\t\"a\", \"b\" # both, of \"them\"\n]\n",
			"[secrets]\nprotect = [\n\t\"a\", \"b\", # both, of \"them\"\n\t\"vault.dat\"\n]\n",
		},
		"list that starts next to its key": {
			"[secrets]\nprotect = [\"a\",\n  \"b\"]\n",
			"[secrets]\nprotect = [\"a\",\n  \"b\", \"vault.dat\"]\n",
		},
		"line breaks of Windows": {
			"[secrets]\r\nprotect = [\r\n  \"a\",\r\n]\r\n",
			"[secrets]\r\nprotect = [\r\n  \"a\",\r\n  \"vault.dat\",\r\n]\r\n",
		},
		"header with a comment": {
			"[secrets]   # see the guide\nprotect = [\"a\"]\n",
			"[secrets]   # see the guide\nprotect = [\"a\", \"vault.dat\"]\n",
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

func TestWithoutPatternKeepsTheRestOfTheList(t *testing.T) {
	for name, tc := range map[string]struct{ before, want string }{
		"first":          {`["x", "a", "b"] # note`, `["a", "b"] # note`},
		"middle":         {`["a", "x", "b"]`, `["a", "b"]`},
		"last":           {`["a", "x",]`, `["a",]`},
		"twice":          {`["x", "a", "x"]`, `["a"]`},
		"twice in a row": {`["x", "x", "a"]`, `["a"]`},
		"a line of its own": {
			"[\n  \"a\", # first\n  \"x\", # goes with it\n  # about b\n  \"b\",\n]",
			"[\n  \"a\", # first\n  # about b\n  \"b\",\n]",
		},
		"the last line": {
			"[\n  \"a\", # first\n  \"x\"\n]",
			"[\n  \"a\", # first\n]",
		},
		"among others on a line": {
			"[\n  \"a\", \"x\", # these two\n  \"b\",\n]",
			"[\n  \"a\", # these two\n  \"b\",\n]",
		},
		"next to the brackets": {
			"[\"a\", # first\n  \"x\"]",
			"[\"a\", # first\n  ]",
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".bulkhead.toml")
			write(t, path, "[secrets]\nprotect = "+tc.before+"\n")
			c, _, err := WithoutPattern(path, "x")
			if want := "[secrets]\nprotect = " + tc.want + "\n"; err != nil || c.After != want {
				t.Errorf("%v: got\n%s\nwant\n%s", err, c.After, want)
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
