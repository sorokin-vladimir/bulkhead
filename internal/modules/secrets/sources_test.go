package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// project writes files and returns the rule set with the built-in lists and
// the extra protect patterns.
func project(t *testing.T, files map[string]string, protect ...string) *rules.Set {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return rules.New(root, t.TempDir(), rules.DefaultProtect(), rules.DefaultAllow()).With(protect, nil, "project")
}

func filter(t *testing.T, m *Module, text string, env ...string) string {
	t.Helper()
	out, _, err := m.Filter(core.Action{Kind: core.Command, Env: env}, text)
	if err != nil {
		t.Fatal(err)
	}
	return out.(string)
}

// A project opened through a link to its folder is the same project.
func TestValuesOfAProjectBehindALink(t *testing.T) {
	set := project(t, map[string]string{".env": "API_TOKEN=tok-7f3a9c11\n"})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(set.Root(), link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	home := t.TempDir()
	m := New(rules.New(link, home, rules.DefaultProtect(), rules.DefaultAllow()), home)
	if got := filter(t, m, "the value tok-7f3a9c11"); got != "the value [REDACTED:KEY:API_TOKEN]" {
		t.Errorf("got %q", got)
	}
}

func TestStubNamesTheKindAndTheSource(t *testing.T) {
	set := project(t, map[string]string{
		"secrets/db.yml":   "db:\n  password: yaml-Pass1\n",
		"secrets/password": "word-Pass2\n",
		"secrets/notes":    "the old server, login admin Kx92mfPq71Lz\n",
		".netrc":           "machine db.example.com login app password net-Pass3\n",
	})
	m := New(set, t.TempDir())
	for in, want := range map[string]string{
		"a yaml-Pass1 b":     "a [REDACTED:KEY:db.password] b",
		"a word-Pass2 b":     "a [REDACTED:FILE:secrets/password] b",
		"a Kx92mfPq71Lz b":   "a [REDACTED:FILE:secrets/notes] b",
		"a net-Pass3 b":      "a [REDACTED:HOST:db.example.com] b",
		"a env-Pass4 b":      "a [REDACTED:ENV:MY_TOKEN] b",
		"login app at admin": "login app at admin",
	} {
		// The file wins over the variable for a value in both.
		if got := filter(t, m, in, "MY_TOKEN=env-Pass4", "OTHER_TOKEN=yaml-Pass1"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestValuesAreFoundInTheFormsOutputShowsThem(t *testing.T) {
	set := project(t, map[string]string{
		"secrets/a.json": `{"quoted": "Zq8\"fake\\Va&x9", "url": "p@ss/w0rd"}`,
		"secrets/b.yml":  "cert: |\n  first line of 20 chars\n  short 1\n  -----BEGIN NOTHING-----\n",
	})
	m := New(set, t.TempDir())
	for _, in := range []string{
		`x Zq8"fake\Va&x9 y`,           // as is
		`x {"k":"Zq8\"fake\\Va&x9"} y`, // JSON
		`x {"k":"Zq8\"fake\\Va\u0026x9"} y`,
		"x postgres://app:p%40ss%2Fw0rd@db/app y", // in a URL
		"x postgres://app:p@ss%2Fw0rd@db/app y",
		"x first line of 20 chars y", // one line of several
	} {
		got := filter(t, m, in)
		if !strings.Contains(got, "[REDACTED:KEY:") || strings.Contains(got, "w0rd") || strings.Contains(got, "fake") || strings.Contains(got, "20 chars") {
			t.Errorf("%q: got %q", in, got)
		}
	}
	// Short lines, and long ones that cannot be told from ordinary text, stay.
	for _, in := range []string{"x short 1 y", "x -----BEGIN NOTHING----- y"} {
		if got := filter(t, m, in); got != in {
			t.Errorf("%q changed to %q", in, got)
		}
	}
}

func TestPrivateKeyFileMasksWholeAndByLine(t *testing.T) {
	lines := []string{fill(64), "/" + fill(63), "c2hvcnQ="}
	key := pemKey("PRIVATE KEY", strings.Join(lines, "\n"))
	set := project(t, map[string]string{"deploy.pem": key + "\n"})
	m := New(set, t.TempDir())
	if got := filter(t, m, "a\n"+key+"\nb"); got != "a\n[REDACTED:FILE:deploy.pem]\nb" {
		t.Errorf("got %q", got)
	}
	for _, l := range lines[:2] {
		if got := filter(t, m, "a "+l+" b"); got != "a [REDACTED:FILE:deploy.pem] b" {
			t.Errorf("got %q", got)
		}
	}
}

func TestOverlappingValuesLeaveNoRest(t *testing.T) {
	secrets := []Secret{
		{Kind: keys.KeyName, Name: "A", Value: "one-two"},
		{Kind: keys.KeyName, Name: "B", Value: "two-three-four"},
		{Kind: keys.KeyName, Name: "C", Value: "KEY:A]"},
	}
	if got, _ := Mask("x one-two-three-four y", secrets); got != "x [REDACTED:KEY:B] y" {
		t.Errorf("got %q", got)
	}
	// A stub is not searched for values.
	if got, _ := Mask("x one-two y", secrets); got != "x [REDACTED:KEY:A] y" {
		t.Errorf("got %q", got)
	}
}

func TestDocsAreMaskedOnlyWhenAskedOrNamed(t *testing.T) {
	files := map[string]string{
		"secrets/README.md": "Example:\nAPI_TOKEN=example-token-123\nthe old server: Kx92mfPq71Lz\n",
		"docs/accounts.md":  "admin Lw83ngQr62Mb here\n",
	}
	const text = "example-token-123 Kx92mfPq71Lz Lw83ngQr62Mb"
	m := New(project(t, files, "docs/accounts.md"), t.TempDir())
	if got := filter(t, m, text); got != "example-token-123 Kx92mfPq71Lz [REDACTED:FILE:docs/accounts.md]" {
		t.Errorf("off: got %q", got)
	}
	want := "[REDACTED:KEY:API_TOKEN] [REDACTED:FILE:secrets/README.md] [REDACTED:FILE:docs/accounts.md]"
	if got := filter(t, m.MaskDocs(), text); got != want {
		t.Errorf("on: got %q", got)
	}
	// Reading stays banned either way.
	if d := m.Decide(core.Action{Kind: core.Read, Paths: []string{filepath.Join(m.set.Root(), "secrets", "README.md")}}); d.Verdict != core.Deny {
		t.Errorf("got %+v", d)
	}
}
