package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// The agent saw a stub where the file has a real value. Writing the stub back
// would destroy the value.
func TestAStubIsNotWrittenOverAValue(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	m := New(rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), home)
	own := stub(kindFormat, "github-token")
	for name, text := range map[string]string{
		"client_test.go": "const token = \"" + "ghp_" + fill(36) + "\"\n",
		"README.md":      "the agent sees " + own + " instead\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, path, text string
		deny             bool
	}{
		{"over the value", "client_test.go", "const token = \"" + own + "\"\n", true},
		{"into a new file", "copy_test.go", "x := \"" + own + "\"", true},
		{"another stub than the file has", "README.md", "see " + stub(kindEnv, "API_TOKEN"), true},
		{"the notice for a failed masking", "client_test.go", "[REDACTED:ERROR:masking-failed] bulkhead could not", true},
		{"text without a stub", "client_test.go", "const token = \"x\"\n", false},
		{"a stub the file has", "README.md", "now the agent sees " + own, false},
		{"a marker of another tool", "client_test.go", "[REDACTED] and [REDACTED:other]", false},
	} {
		for _, path := range []string{tc.path, filepath.Join(root, tc.path)} {
			d := m.Decide(core.Action{Kind: core.Write, Cwd: root, Paths: []string{path}, Written: []string{"first", tc.text}})
			if (d.Verdict == core.Deny) != tc.deny {
				t.Errorf("%s: got %v %q", tc.name, d.Verdict, d.Reason)
			}
			// The reason goes into the journal, a key's name must not.
			if strings.Contains(d.Reason, "API_TOKEN") {
				t.Errorf("%s: the reason quotes the stub: %q", tc.name, d.Reason)
			}
		}
	}
	a := core.Action{Kind: core.Write, Cwd: root, Paths: []string{"client_test.go"}, Written: []string{own}}
	if d := m.GuardOnly().Decide(a); d.Verdict != core.Allow {
		t.Errorf("nothing is masked with the module off, so nothing is refused, got %q", d.Reason)
	}
}
