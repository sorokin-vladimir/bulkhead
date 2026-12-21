package secrets

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

func TestDecideNamesModuleAndRule(t *testing.T) {
	set, root := maskProject(t)
	m := New(set, t.TempDir())
	cases := []struct {
		a    core.Action
		rule string
	}{
		{core.Action{Kind: core.Read, Paths: []string{".env"}, Cwd: root}, ".env"},
		{core.Action{Kind: core.Command, Command: "printenv", Cwd: root}, ruleCommand},
		{core.Action{Kind: core.Command, Command: "bulkhead keys .env", Cwd: root}, ruleKeys},
		{core.Action{Kind: core.Write, Paths: []string{"ok.txt", ".bulkhead.toml"}, Cwd: root}, ".bulkhead.toml"},
	}
	for _, tc := range cases {
		d := m.Decide(tc.a)
		if d.Verdict != core.Deny || d.Module != Name || d.Rule != tc.rule || d.Reason == "" {
			t.Errorf("%+v: got %+v", tc.a, d)
		}
	}
	for _, a := range []core.Action{
		{Kind: core.Read, Paths: []string{".env.example"}, Cwd: root},
		{Kind: core.Command, Command: "go test ./...", Cwd: root},
		{Kind: core.Other, Tool: "mcp__fs__read_file", Cwd: root},
	} {
		if d := m.Decide(a); d != (core.Decision{}) {
			t.Errorf("%+v: got %+v", a, d)
		}
	}
}

// A module judges actions, not hook events: it must not depend on the host
// adapters or on how rules are laid out in host settings.
func TestModuleImportsNoHostCode(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(".", e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, banned := range []string{"/internal/host", "/internal/native", "/internal/install", "/internal/doctor"} {
				if strings.HasSuffix(p, banned) {
					t.Errorf("%s imports %s", e.Name(), p)
				}
			}
		}
	}
}
