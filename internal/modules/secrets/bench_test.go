package secrets

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// TestBench masks texts from outside the repository, so that another project's
// cases can be graded without copying them here: BULKHEAD_BENCH names a file
// with a JSON list of strings, and the masked ones go next to it, into the
// same name with .out. No value is known, only what the text itself shows.
func TestBench(t *testing.T) {
	path := os.Getenv("BULKHEAD_BENCH")
	if path == "" {
		t.Skip("BULKHEAD_BENCH is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	if err := json.Unmarshal(data, &texts); err != nil {
		t.Fatal(err)
	}
	root, home := t.TempDir(), t.TempDir()
	m := New(rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), home)
	for i, s := range texts {
		out, changed, err := m.Filter(core.Action{Kind: core.Command, Cwd: root}, s)
		if err != nil {
			t.Fatal(err)
		}
		if changed {
			texts[i], _ = out.(string)
		}
	}
	if data, err = json.Marshal(texts); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".out", data, 0o600); err != nil {
		t.Fatal(err)
	}
}
