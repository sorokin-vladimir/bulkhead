package rules

import (
	"os"
	"path/filepath"
	"testing"
)

// An absolute pattern written through a link names the same file as the path
// the link resolves to, for bans and for exceptions alike.
func TestAbsolutePatternThroughALink(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	file := filepath.Join(real, "vault.dat")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	viaLink := filepath.ToSlash(filepath.Join(link, "vault.dat"))

	s := New(t.TempDir(), t.TempDir(), toRules([]string{viaLink}, "test"), nil)
	if _, ok := s.Match(file); !ok {
		t.Error("a ban through the link covers the real path")
	}
	s = New(t.TempDir(), t.TempDir(), toRules([]string{"*.dat"}, "test"), toRules([]string{viaLink}, "test"))
	if _, ok := s.Match(filepath.Join(link, "vault.dat")); ok {
		t.Error("an allow through the link opens the file by either path")
	}
}
