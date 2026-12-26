package rules

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A walked file is matched without asking the disk for its links again. The
// answers must be those of the slow way, whatever stands in the tree.
func TestWalkedFilesMatchLikeSinglePaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a right of their own on Windows")
	}
	base, home := t.TempDir(), t.TempDir()
	root := filepath.Join(base, "project")
	write := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range []string{".env", ".ENV.local", ".env.example", "src/a.go", "secrets/b.txt", "deep/x/id_rsa", "deep/key.pub", "vault/c.txt", "Conf/D.json", "node_modules/.env"} {
		write(filepath.Join(root, filepath.FromSlash(rel)))
	}
	write(filepath.Join(home, ".aws", "credentials"))
	write(filepath.Join(base, "outside.pem"))
	link("../.env", filepath.Join(root, "src", "config.txt"))
	link(filepath.Join(home, ".aws", "credentials"), filepath.Join(root, "aws.txt"))
	link(filepath.Join(base, "outside.pem"), filepath.Join(root, "cert.txt"))
	link("src/config.txt", filepath.Join(root, "twice.txt"))
	link("a.go", filepath.Join(root, "src", "plain.txt"))
	link("nowhere", filepath.Join(root, "broken.pem"))
	link("vault", filepath.Join(root, "folder"))
	link(root, filepath.Join(base, "alias"))

	for _, start := range []string{root, filepath.Join(base, "alias")} {
		set := New(start, home, DefaultProtect(), DefaultAllow()).
			With([]string{"vault/**", "conf/*.json", filepath.ToSlash(root) + "/src/a.go"}, []string{"vault/none"}, "user")
		tree, _, err := set.Walk(set.Root())
		if err != nil {
			t.Fatal(err)
		}
		rels, _, err := Files(set.Root())
		if err != nil {
			t.Fatal(err)
		}
		if len(tree) != len(rels) {
			t.Fatalf("%s: %d files walked, want %d", start, len(tree), len(rels))
		}
		protected := map[string]bool{}
		for i, f := range tree {
			abs := filepath.Join(set.Root(), filepath.FromSlash(rels[i]))
			if f.Rel != rels[i] || f.Abs != abs {
				t.Fatalf("got %q %q, want %q %q", f.Rel, f.Abs, rels[i], abs)
			}
			rule, ok := set.MatchFile(f)
			wantRule, want := set.Match(abs)
			if ok != want || rule != wantRule {
				t.Errorf("%s: MatchFile says %v %v, Match %v %v", f.Rel, rule, ok, wantRule, want)
			}
			if set.AllowedFile(f) != set.Allowed(abs) {
				t.Errorf("%s: AllowedFile differs from Allowed", f.Rel)
			}
			for _, r := range set.Protected() {
				if covered := len(set.Covered(r, []File{f})) == 1; covered != set.MatchesRule(r, abs) {
					t.Errorf("%s, rule %s: Covered differs from MatchesRule", f.Rel, r.Pattern)
				}
			}
			protected[f.Rel] = ok
		}
		for _, rel := range []string{".env", "src/config.txt", "aws.txt", "cert.txt", "twice.txt", "broken.pem", "vault/c.txt", "secrets/b.txt", "src/a.go", "src/plain.txt"} {
			if !protected[rel] {
				t.Errorf("%s: %s is not protected", start, rel)
			}
		}
		for _, rel := range []string{".env.example", "deep/key.pub"} {
			if protected[rel] {
				t.Errorf("%s: %s is protected", start, rel)
			}
		}
	}
}
