package rules

import (
	"os"
	"slices"
)

// program is a file the hook runs through, or a place where one would run
// instead of it.
type program struct {
	path string
	// names are its variants after Fold.
	names []string
	// exists is false for a place that is free so far.
	exists bool
}

// WithPrograms returns the set with files that may not change either, since
// the hook runs through them. They differ from machine to machine, so they
// are not among the rules the hosts get.
func (s *Set) WithPrograms(paths ...string) *Set {
	out := *s
	out.programs = slices.Clone(s.programs)
	for _, p := range paths {
		_, err := os.Lstat(p)
		out.programs = append(out.programs, program{p, foldAll(variants(p)), err == nil})
	}
	return &out
}

// matchProgram reports the program at candidate; with tree also one in the
// folder candidate, if there is any yet.
func (s *Set) matchProgram(candidate string, tree bool) (Rule, bool) {
	folded := Fold(candidate)
	for _, p := range s.programs {
		if slices.Contains(p.names, folded) ||
			tree && p.exists && slices.ContainsFunc(p.names, func(n string) bool { return within(n, folded) }) {
			return Rule{Pattern: p.path, Source: GuardSource}, true
		}
	}
	return Rule{}, false
}
