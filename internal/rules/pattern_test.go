package rules

import (
	"testing"

	"github.com/bmatcuk/doublestar/v4"
)

// The shortcuts of glob must not change what a pattern matches.
func TestGlobMatchesLikeDoublestar(t *testing.T) {
	patterns := []string{
		".env", "*.pem", "*", "**", "*.env", ".env.*.local", "secrets/**", "a/*.json", "**/x", "*/x", "a/**/b", "[ab].txt", "{a,b}.txt", "a?c", `a\*b`, "*.*", "/", "a/b", "*a*", "/v/**", "a/{b,c}/**", "",
	}
	names := []string{
		"", ".", ".env", "x.env", "x.pem", ".pem", "d/x.pem", ".env.a.local", ".env.local", "secrets", "secrets/a", "secrets/a/b", "secretsx", "a/x.json", "a/b/x.json", "x", "a/x", "a/b", "a/c/b", "a/c/d/b",
		"a.txt", "b.txt", "c.txt", "abc", "a*b", "a/b/c", "a/c/x", "/v", "/v/x", "/", "a", "a/",
	}
	for _, p := range patterns {
		for _, n := range names {
			want, err := doublestar.Match(p, n)
			if got := newGlob(p).match(n); got != (want && err == nil) {
				t.Errorf("%q on %q: got %v, doublestar says %v", p, n, got, want)
			}
		}
	}
}
