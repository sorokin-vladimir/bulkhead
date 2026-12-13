package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newSet(t *testing.T, protect, allow []string) (*Set, string, string) {
	t.Helper()
	root := t.TempDir()
	home := t.TempDir()
	return New(root, home, nil, nil).With(protect, allow, "test"), root, home
}

func TestBasenamePatternMatchesAtAnyDepth(t *testing.T) {
	s, root, _ := newSet(t, []string{".env*"}, nil)
	for _, p := range []string{".env", ".env.local", "apps/web/.env.production"} {
		if _, ok := s.Match(filepath.Join(root, p)); !ok {
			t.Errorf("%s should be protected", p)
		}
	}
	if _, ok := s.Match(filepath.Join(root, "src/env.go")); ok {
		t.Error("src/env.go should not be protected")
	}
}

func TestAllowWinsOverProtect(t *testing.T) {
	s, root, _ := newSet(t, []string{".env*"}, []string{".env.example"})
	if _, ok := s.Match(filepath.Join(root, ".env.example")); ok {
		t.Error(".env.example is allowed")
	}
	if _, ok := s.Match(filepath.Join(root, ".env")); !ok {
		t.Error(".env is still protected")
	}
}

func TestPatternWithSlashIsAnchoredToRoot(t *testing.T) {
	s, root, _ := newSet(t, []string{"secrets/**"}, nil)
	if _, ok := s.Match(filepath.Join(root, "secrets/prod/db.json")); !ok {
		t.Error("secrets/prod/db.json should be protected")
	}
	if _, ok := s.Match(filepath.Join(root, "app/secrets/db.json")); ok {
		t.Error("app/secrets/db.json is outside the anchored pattern")
	}
}

func TestHomePattern(t *testing.T) {
	s, _, home := newSet(t, []string{"~/.aws/credentials"}, nil)
	if _, ok := s.Match(filepath.Join(home, ".aws/credentials")); !ok {
		t.Error("~/.aws/credentials should be protected")
	}
}

func TestRelativePathResolvesAgainstRoot(t *testing.T) {
	s, _, _ := newSet(t, []string{".env"}, nil)
	if _, ok := s.MatchFrom(s.Root(), "src/../.env"); !ok {
		t.Error("src/../.env resolves to .env")
	}
}

func TestKindOfRecognisesWindowsDrives(t *testing.T) {
	for pattern, want := range map[string]Kind{
		"C:/secrets/app.key": Absolute,
		`D:\keys\*.pem`:      Absolute,
		"/etc/app.key":       Absolute,
		"~/.aws/credentials": Home,
		"secrets/**":         Anchored,
		"*.pem":              Basename,
	} {
		if got := KindOf(pattern); got != want {
			t.Errorf("%s: got %v, want %v", pattern, got, want)
		}
	}
}

func TestSymlinkToProtectedFileIsProtected(t *testing.T) {
	s, root, _ := newSet(t, []string{".env"}, nil)
	target := filepath.Join(root, ".env")
	link := filepath.Join(root, "link.txt")
	if err := os.WriteFile(target, []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable here (Windows without developer mode): %v", err)
	}
	if _, ok := s.Match(link); !ok {
		t.Error("a symlink to .env should be protected")
	}
}

func TestMatchReportsTheRule(t *testing.T) {
	s, root, _ := newSet(t, []string{"*.pem"}, nil)
	rule, ok := s.Match(filepath.Join(root, "certs/server.pem"))
	if !ok || rule.Pattern != "*.pem" || rule.Source != "test" {
		t.Errorf("got %+v, %v", rule, ok)
	}
}

func TestDefaultsProtectCommonSecrets(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	s := New(root, home, DefaultProtect(), DefaultAllow())
	protected := []string{
		filepath.Join(root, ".env"),
		filepath.Join(root, "config/.env.production"),
		filepath.Join(root, "keys/server.pem"),
		filepath.Join(root, "id_ed25519"),
		filepath.Join(home, ".ssh/id_rsa"),
		filepath.Join(home, ".aws/credentials"),
	}
	for _, p := range protected {
		if _, ok := s.Match(p); !ok {
			t.Errorf("%s should be protected by default", p)
		}
	}
	open := []string{
		filepath.Join(root, ".env.example"),
		filepath.Join(root, ".env.sample"),
		filepath.Join(home, ".ssh/id_rsa.pub"),
		filepath.Join(root, "src/main.go"),
	}
	for _, p := range open {
		if _, ok := s.Match(p); ok {
			t.Errorf("%s should stay readable by default", p)
		}
	}
}

// Hosts cannot carve an exception out of a deny glob, so no default allow
// pattern may name a file that a default protect pattern covers.
func TestDefaultAllowNeverOverlapsDefaultProtect(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	protectOnly := New(root, home, DefaultProtect(), nil)
	for _, a := range DefaultAllow() {
		sample := sampleName(a.Pattern)
		p := filepath.Join(root, sample)
		if strings.HasPrefix(a.Pattern, "~/") {
			p = filepath.Join(home, sample[2:])
		}
		if rule, ok := protectOnly.Match(p); ok {
			t.Errorf("allow %q overlaps protect %q", a.Pattern, rule.Pattern)
		}
	}
}

func TestConventionalEnvNamesAreProtected(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	s := New(root, home, DefaultProtect(), DefaultAllow())
	for _, name := range []string{".env.local", ".env.production.local", ".env.development", ".env.staging", ".env.test"} {
		if _, ok := s.Match(filepath.Join(root, name)); !ok {
			t.Errorf("%s should be protected by default", name)
		}
	}
}

func TestSelfProtectionIsAlwaysReadonly(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	// No defaults, an allow rule for the file: self-protection still holds.
	s := New(root, home, nil, nil).With(nil, []string{".claude/settings.json"}, "project")
	for _, p := range []string{
		filepath.Join(root, ".claude/settings.json"),
		filepath.Join(root, ".sorokin-skills.toml"),
		filepath.Join(home, ".claude/settings.json"),
		filepath.Join(home, ".config/sorokin-skills/config.toml"),
		filepath.Join(root, ".codex/config.toml"),
		filepath.Join(root, ".git/hooks/pre-commit"),
	} {
		rule, ok := s.MatchReadonly(p, false)
		if !ok || rule.Source != GuardSource {
			t.Errorf("%s should be read-only by self-protection, got %+v %v", p, rule, ok)
		}
		if _, ok := s.Match(p); ok {
			t.Errorf("%s should stay readable", p)
		}
	}
}

func TestUserReadonlyAddsToSelfProtection(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	s := New(root, home, nil, nil).WithReadonly([]string{"~/.config/tele/config.yml"}, "global")
	rule, ok := s.MatchReadonly(filepath.Join(home, ".config/tele/config.yml"), false)
	if !ok || rule.Source != "global" {
		t.Errorf("got %+v %v", rule, ok)
	}
	if _, ok := s.MatchReadonly(filepath.Join(root, ".claude/settings.json"), false); !ok {
		t.Error("user rules must not replace self-protection")
	}
	if _, ok := s.MatchReadonly(filepath.Join(home, ".codex/config.toml"), false); !ok {
		t.Error("the global Codex config is self-protected")
	}
	if _, ok := s.MatchReadonly(filepath.Join(home, ".codex/hooks.json"), false); !ok {
		t.Error("the global Codex hooks are self-protected")
	}
	if got := s.Readonly(); len(got) == 0 || got[0].Source != GuardSource || got[len(got)-1].Source != "global" {
		t.Errorf("self-protection first, then user rules: %+v", got)
	}
}

func TestReadonlyTreeCoversParents(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	s := New(root, home, nil, nil)
	for _, p := range []string{filepath.Join(root, ".claude"), root, home, filepath.Join(home, ".config")} {
		if _, ok := s.MatchReadonly(p, true); !ok {
			t.Errorf("removing %s removes a read-only file", p)
		}
		if _, ok := s.MatchReadonly(p, false); ok {
			t.Errorf("%s itself is not read-only", p)
		}
	}
	if _, ok := s.MatchReadonly(filepath.Join(root, "src"), true); ok {
		t.Error("src holds no read-only file")
	}
}

func sampleName(pattern string) string {
	return strings.NewReplacer("**", "x", "*", "x", "?", "x").Replace(pattern)
}
