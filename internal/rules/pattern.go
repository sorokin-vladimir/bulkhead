package rules

import (
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/bmatcuk/doublestar/v4"
)

// pattern is the text of a rule, ready to be compared with many paths.
type pattern struct {
	kind Kind
	// texts are what a path is compared with: one for every name of the home
	// folder, or for an absolute pattern the one it resolves to as well.
	texts func() []glob
}

// glob is one pattern after Fold. Most are a plain name or end in one, and
// for those the slow comparison is spared.
type glob struct {
	text string
	form globForm
	// begin is the plain text any match starts with.
	begin string
}

type globForm int

const (
	anyGlob globForm = iota
	literal          // no glob in it
	suffix           // a star, then plain text: *.pem
)

func newGlob(text string) glob {
	text = Fold(text)
	const special = `*?[{\`
	at := strings.IndexAny(text, special)
	switch {
	case at < 0:
		return glob{text: text, form: literal}
	case text[0] == '*' && !strings.ContainsAny(text[1:], special+"/"):
		return glob{text: text[1:], form: suffix}
	}
	// dir/** takes in dir itself.
	return glob{text: text, form: anyGlob, begin: strings.TrimSuffix(text[:at], "/")}
}

// match compares g with a name that went through Fold.
func (g glob) match(name string) bool {
	switch g.form {
	case literal:
		return g.text == name
	case suffix:
		return strings.HasSuffix(name, g.text) && strings.IndexByte(name, '/') < 0
	}
	if !strings.HasPrefix(name, g.begin) {
		return false
	}
	ok, err := doublestar.Match(g.text, name)
	return err == nil && ok
}

func newPattern(text string, homes []string) *pattern {
	p := &pattern{kind: KindOf(text)}
	switch p.kind {
	case Home:
		var texts []glob
		for _, home := range homes {
			texts = append(texts, newGlob(path.Join(filepath.ToSlash(home), text[2:])))
		}
		p.texts = func() []glob { return texts }
	case Absolute:
		// Asking the disk waits until some path is compared.
		p.texts = sync.OnceValue(func() []glob {
			slashed := strings.ReplaceAll(text, `\`, "/")
			texts := []glob{newGlob(slashed)}
			if real := resolvedPattern(slashed); real != slashed {
				texts = append(texts, newGlob(real))
			}
			return texts
		})
	default:
		texts := []glob{newGlob(text)}
		p.texts = func() []glob { return texts }
	}
	return p
}

// name is a path taken apart the ways patterns look at it, after Fold and
// with slashes.
type name struct {
	path string
	base string
	// inRoots is the path from every root that holds it.
	inRoots []string
}

func (s *Set) name(p string) name {
	n := name{path: filepath.ToSlash(Fold(p))}
	n.base = path.Base(n.path)
	for _, root := range s.foldedRoots {
		if rel, ok := below(filepath.ToSlash(root), n.path); ok {
			n.inRoots = append(n.inRoots, rel)
		}
	}
	return n
}

// below is the way from dir down to p, "." for dir itself.
func below(dir, p string) (string, bool) {
	if p == dir {
		return ".", true
	}
	rest, ok := strings.CutPrefix(p, strings.TrimSuffix(dir, "/")+"/")
	return rest, ok
}

func (p *pattern) matches(n name) bool {
	for _, g := range p.texts() {
		switch p.kind {
		case Home, Absolute:
			if g.match(n.path) {
				return true
			}
		case Basename:
			if g.match(n.base) {
				return true
			}
		default:
			for _, rel := range n.inRoots {
				if g.match(rel) {
					return true
				}
			}
		}
	}
	return false
}
