// Package rules decides whether a path is protected.
//
// Pattern forms, close to .gitignore:
//   - no slash ("*.pem", ".env*"): matches the file name at any depth, anywhere;
//   - with a slash ("secrets/**"): anchored to the project root;
//   - "~/" prefix: anchored to the home directory;
//   - leading "/": an absolute path.
//
// For one path the upper rule wins: self-protection; an allow of the user
// config; a protect without a glob; the built-in allow; a protect with a glob
// and the built-in list. A symlink is judged by its own path and by the path
// it points to, so a link to a protected file is protected.
package rules

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// Rule is one pattern and where it came from (default, global, project).
type Rule struct {
	Pattern string
	Source  string
}

// Set holds the protect, allow and read-only rules for one project.
type Set struct {
	// roots are the directories anchored patterns start from, the project's
	// own first, each also with its links resolved.
	roots []string
	// more are the roots added to the project's own.
	more     []string
	homes    []string
	protect  []Rule
	allow    []Rule
	readonly []Rule
	// foldedRoots and foldedHomes are roots and homes after Fold: they are
	// compared with every file of the project.
	foldedRoots []string
	foldedHomes []string
	programs    []program
}

func foldAll(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = Fold(p)
	}
	return out
}

// New builds a set for the project at root, with home as the home directory.
// The set always carries the self-protection read-only rules.
func New(root, home string, protect, allow []Rule) *Set {
	s := &Set{
		roots:    variants(root),
		homes:    variants(home),
		protect:  append([]Rule(nil), protect...),
		allow:    append([]Rule(nil), allow...),
		readonly: toRules(guardReadonly, GuardSource),
	}
	s.foldedRoots, s.foldedHomes = foldAll(s.roots), foldAll(s.homes)
	return s
}

// With returns the set extended by protect and allow patterns from one source.
func (s *Set) With(protect, allow []string, source string) *Set {
	out := *s
	out.protect = append(append([]Rule(nil), s.protect...), toRules(protect, source)...)
	out.allow = append(append([]Rule(nil), s.allow...), toRules(allow, source)...)
	return &out
}

// WithReadonly returns the set with read-only patterns from one source added
// after the ones it has. Self-protection always stays.
func (s *Set) WithReadonly(patterns []string, source string) *Set {
	out := *s
	out.readonly = append(append([]Rule(nil), s.readonly...), toRules(patterns, source)...)
	return &out
}

// Readonly lists the read-only rules: self-protection first, then the config's.
func (s *Set) Readonly() []Rule { return append([]Rule(nil), s.readonly...) }

// Root is the project root the set was built for.
func (s *Set) Root() string { return s.roots[0] }

// WithRoots returns the set whose anchored patterns, self-protection
// included, hold from more roots too.
func (s *Set) WithRoots(roots ...string) *Set {
	out := *s
	out.roots = append([]string(nil), s.roots...)
	out.more = append(append([]string(nil), s.more...), roots...)
	for _, r := range roots {
		out.roots = append(out.roots, variants(r)...)
	}
	out.foldedRoots = foldAll(out.roots)
	return &out
}

// Elsewhere are the added roots whose files lie outside the project and may
// be listed: a repository that holds the home folder is too large for that.
func (s *Set) Elsewhere() []string {
	var out []string
	for _, r := range s.more {
		aroundHome := slices.ContainsFunc(s.homes, func(home string) bool { return within(home, r) })
		if !s.inProject(r) && !aroundHome {
			out = append(out, r)
		}
	}
	return out
}

// inProject reports whether p lies in the project, whichever way both are
// spelled.
func (s *Set) inProject(p string) bool {
	for _, root := range variants(s.Root()) {
		for _, v := range variants(p) {
			if within(v, root) {
				return true
			}
		}
	}
	return false
}

// MatchFrom resolves p against base when it is relative, then calls Match.
func (s *Set) MatchFrom(base, p string) (Rule, bool) {
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	return s.Match(p)
}

// Match reports the rule that protects the absolute path p, if any.
func (s *Set) Match(p string) (Rule, bool) {
	for _, candidate := range variants(p) {
		if s.allowed(candidate) {
			continue
		}
		if rule, ok := s.find(s.protect, candidate); ok {
			return rule, true
		}
	}
	return Rule{}, false
}

// MatchReadonly reports the read-only rule that forbids changing the absolute
// path p. With tree, p is also caught when it is a directory holding a
// read-only file, for commands that remove or move a whole tree. Allow rules
// do not apply: they are exceptions to protect only.
func (s *Set) MatchReadonly(p string, tree bool) (Rule, bool) {
	for _, candidate := range variants(p) {
		if rule, ok := s.find(s.readonly, candidate); ok {
			return rule, true
		}
		if rule, ok := s.matchProgram(candidate, tree); ok {
			return rule, true
		}
		if !tree {
			continue
		}
		for _, rule := range s.readonly {
			for _, base := range s.bases(rule) {
				if within(base, candidate) {
					return rule, true
				}
			}
		}
	}
	return Rule{}, false
}

// bases are the absolute paths a rule's matches lie under: the pattern up to
// its first glob character. A basename rule has none.
func (s *Set) bases(rule Rule) []string {
	lit := rule.Pattern
	if i := strings.IndexAny(lit, "*?[{"); i >= 0 {
		lit = lit[:i]
	}
	lit = strings.TrimSuffix(lit, "/")
	var out []string
	switch KindOf(rule.Pattern) {
	case Home:
		rel := strings.TrimPrefix(strings.TrimPrefix(lit, "~"), "/")
		for _, home := range s.homes {
			out = append(out, filepath.Join(home, filepath.FromSlash(rel)))
		}
	case Absolute:
		out = append(out, filepath.FromSlash(lit))
	case Anchored:
		for _, root := range s.roots {
			out = append(out, filepath.Join(root, filepath.FromSlash(lit)))
		}
	}
	return out
}

// within reports whether p is dir or lies inside it.
func within(p, dir string) bool {
	rel, err := filepath.Rel(Fold(dir), Fold(p))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *Set) allowed(p string) bool {
	_, ok := s.allowRule(p)
	return ok
}

// allowRule is the allow rule that opens p. A built-in one gives way to a
// protect rule of a config without a glob.
func (s *Set) allowRule(p string) (Rule, bool) {
	p = Fold(p)
	var builtIn Rule
	for _, rule := range s.allow {
		if !s.matches(rule.Pattern, p) {
			continue
		}
		if rule.Source != DefaultSource {
			return rule, true
		}
		builtIn = rule
	}
	if builtIn.Pattern == "" {
		return Rule{}, false
	}
	for _, rule := range s.protect {
		if rule.Source != DefaultSource && !hasGlob(rule.Pattern) && s.matches(rule.Pattern, p) {
			return Rule{}, false
		}
	}
	return builtIn, true
}

func hasGlob(pattern string) bool { return strings.ContainsAny(pattern, "*?[{") }

// Kind is the form of a pattern, which decides what it is anchored to.
type Kind int

// Pattern forms.
const (
	Basename Kind = iota // no slash: the file name at any depth
	Anchored             // with a slash: relative to the project root
	Home                 // "~/" prefix
	Absolute             // leading "/"
)

// KindOf tells the form of a pattern.
func KindOf(pattern string) Kind {
	switch {
	case strings.HasPrefix(pattern, "~/"):
		return Home
	case strings.HasPrefix(pattern, "/") || hasDrive(pattern):
		return Absolute
	case strings.Contains(pattern, "/"):
		return Anchored
	default:
		return Basename
	}
}

// hasDrive reports a Windows drive prefix such as "C:/" or `C:\`.
func hasDrive(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\') &&
		(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z')
}

// Protected lists the protect rules in order.
func (s *Set) Protected() []Rule { return append([]Rule(nil), s.protect...) }

// Allowed reports whether an allow rule covers p or the file p links to.
func (s *Set) Allowed(p string) bool {
	_, ok := s.AllowedBy(p)
	return ok
}

// AllowedBy is the allow rule Allowed goes by.
func (s *Set) AllowedBy(p string) (Rule, bool) {
	for _, candidate := range variants(p) {
		if rule, ok := s.allowRule(candidate); ok {
			return rule, true
		}
	}
	return Rule{}, false
}

// MatchesRule reports whether rule alone covers the absolute path p.
func (s *Set) MatchesRule(rule Rule, p string) bool {
	for _, candidate := range variants(p) {
		if s.matches(rule.Pattern, Fold(candidate)) {
			return true
		}
	}
	return false
}

// Short is the absolute path p with ~/ for the home folder.
func (s *Set) Short(p string) string {
	if rel, err := filepath.Rel(s.homes[0], p); err == nil && within(p, s.homes[0]) {
		return "~/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(p)
}

// Named reports whether a protect rule without a glob covers the absolute
// path p: the person meant this file, not a folder or a kind of files.
func (s *Set) Named(p string) bool {
	for _, rule := range s.protect {
		if !hasGlob(rule.Pattern) && s.MatchesRule(rule, p) {
			return true
		}
	}
	return false
}

func (s *Set) find(rules []Rule, p string) (Rule, bool) {
	p = Fold(p)
	for _, rule := range rules {
		if s.matches(rule.Pattern, p) {
			return rule, true
		}
	}
	return Rule{}, false
}

// matches compares p, which went through Fold, with a pattern.
func (s *Set) matches(pattern, p string) bool {
	slashed := filepath.ToSlash(p)
	switch KindOf(pattern) {
	case Home:
		for _, home := range s.foldedHomes {
			if match(path.Join(filepath.ToSlash(home), pattern[2:]), slashed) {
				return true
			}
		}
		return false
	case Absolute:
		pat := strings.ReplaceAll(pattern, `\`, "/")
		if match(pat, slashed) {
			return true
		}
		real := resolvedPattern(pat)
		return real != pat && match(real, slashed)
	case Basename:
		return match(pattern, path.Base(slashed))
	default:
		for _, root := range s.foldedRoots {
			rel, err := filepath.Rel(root, p)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			if match(pattern, filepath.ToSlash(rel)) {
				return true
			}
		}
		return false
	}
}

// resolvedPattern is an absolute pattern with links in its literal part
// resolved, as the paths it is compared with are: on macOS /var/x and
// /private/var/x are one file. The pattern itself when nothing resolves.
func resolvedPattern(pat string) string {
	lit := pat
	if i := strings.IndexAny(lit, "*?[{"); i >= 0 {
		lit = lit[:i]
	}
	dir := path.Dir(lit)
	if strings.HasSuffix(lit, "/") {
		dir = strings.TrimSuffix(lit, "/")
	}
	real, err := filepath.EvalSymlinks(filepath.FromSlash(dir))
	if err != nil {
		return pat
	}
	return filepath.ToSlash(real) + pat[len(dir):]
}

// match compares a name, which went through Fold, with a whole pattern.
func match(pattern, name string) bool {
	ok, err := doublestar.Match(Fold(pattern), name)
	return err == nil && ok
}

// variants is the cleaned path plus its symlink-resolved form when that differs.
//
// The path must come as it was written: after a link, ".." leads to the
// folder of the link's target, so link/../x is another file than x.
func variants(p string) []string {
	clean := filepath.Clean(p)
	out := []string{clean}
	add := func(v string) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	add(resolve(clean))
	if p != clean {
		add(resolve(p))
	}
	if runtime.GOOS == "darwin" {
		// The same files under a second name, which is no link.
		for _, v := range out {
			if rest, ok := strings.CutPrefix(v, "/System/Volumes/Data/"); ok {
				add("/" + rest)
			}
		}
	}
	return out
}

// resolve is p with its links resolved. The file may not exist yet, nor its
// folder: then the nearest one that does is resolved, so /var and
// /private/var style aliases still line up.
func resolve(p string) string {
	rest := ""
	for dir := p; ; {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest)
		}
		parent, name := filepath.Split(strings.TrimRightFunc(dir, func(r rune) bool { return r < 0x80 && os.IsPathSeparator(uint8(r)) }))
		if parent == "" || parent == dir {
			return filepath.Clean(p)
		}
		dir, rest = parent, filepath.Join(name, rest)
	}
}

func toRules(patterns []string, source string) []Rule {
	out := make([]Rule, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, Rule{Pattern: p, Source: source})
	}
	return out
}
