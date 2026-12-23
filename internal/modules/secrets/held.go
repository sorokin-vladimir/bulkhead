package secrets

import (
	"maps"
	"slices"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// A secret kept in a variable lives until the end of the line, so it passes
// only when the whole line shows that curl alone gets it.

// heldReason is why a secret may not be kept in a variable here.
const heldReason = "a secret kept in a variable may show up later in the command; " +
	`run the secret manager where curl sends the value: curl -H "Authorization: Bearer $(...)"`

// hiddenUses are words that let a variable out unseen: they run other text in
// the same shell, print each command, or hand the variable to all of them.
var hiddenUses = []string{"eval", "source", "trap", "export", "xtrace", "allexport"}

// held lists the substitutions that put a secret into a variable: those whose
// variable goes to curl only, and the rest.
func (c Context) held(file *syntax.File) (sent, refused []*syntax.CmdSubst) {
	type holding struct {
		name string
		s    *syntax.CmdSubst
	}
	var all []holding
	names := map[*syntax.Lit]bool{}
	syntax.Walk(file, func(n syntax.Node) bool {
		x, ok := n.(*syntax.CallExpr)
		if !ok || len(x.Args) > 0 {
			return true
		}
		for _, a := range x.Assigns {
			if s := whole(a); s != nil && c.onlyManager(s) {
				all = append(all, holding{a.Name.Value, s})
				names[a.Name] = true
			}
		}
		return true
	})
	if len(all) == 0 {
		return nil, nil
	}

	// The line may give curl its options in variables, and set them later
	// than they are looked at here. What it learns must not leak out.
	vars := *c.vars
	vars.assigned = maps.Clone(vars.assigned)
	c.vars = &vars
	syntax.Walk(file, func(n syntax.Node) bool {
		c.learn(n)
		return true
	})

	hidden := false
	uses := map[string]int{}
	shown := map[string]bool{}
	var unseen []syntax.WordPart
	syntax.Walk(file, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.CallExpr:
			hidden = hidden || c.hides(x)
			unseen = append(unseen, c.unseen(x)...)
		case *syntax.ParamExp:
			if x.Excl || x.Flags != nil {
				hidden = true
			}
			if plain(x) && slices.Contains(unseen, syntax.WordPart(x)) {
				uses[x.Param.Value]++
				return false
			}
		case *syntax.Lit:
			// Any other mention, be it $NAME, export NAME or REF=NAME.
			if !names[x] {
				shown[x.Value] = true
			}
		case *syntax.SglQuoted:
			shown[x.Value] = true
		}
		return true
	})
	for _, h := range all {
		_, exported := c.environment(h.name)
		if !hidden && !exported && uses[h.name] > 0 && !shown[h.name] && rules.SecretName.MatchString(h.name) {
			sent = append(sent, h.s)
		} else {
			refused = append(refused, h.s)
		}
	}
	return sent, refused
}

// whole is the substitution an assignment consists of: NAME=$(...).
func whole(a *syntax.Assign) *syntax.CmdSubst {
	if a.Append || a.Name == nil || a.Index != nil || a.Value == nil || len(a.Value.Parts) != 1 {
		return nil
	}
	part := a.Value.Parts[0]
	if q, ok := part.(*syntax.DblQuoted); ok && len(q.Parts) == 1 {
		part = q.Parts[0]
	}
	s, _ := part.(*syntax.CmdSubst)
	return s
}

// plain reports whether a variable is used as $NAME or ${NAME}.
func plain(p *syntax.ParamExp) bool {
	return p.Param != nil && p.Flags == nil && !p.Excl && !p.Length && !p.Width && !p.IsSet &&
		p.Index == nil && p.Slice == nil && p.Repl == nil && p.Names == 0 && p.Exp == nil && len(p.Modifiers) == 0
}

// hides reports whether a call may use a variable in a way the text of the
// line does not show.
func (c Context) hides(x *syntax.CallExpr) bool {
	for _, args := range c.readings(x.Args) {
		if len(args) == 0 {
			continue
		}
		if name := commandOf(args); name == "" || name == "." {
			return true
		}
		sets := false
		for _, a := range args {
			sets = sets || a.text == "set"
			if slices.Contains(hiddenUses, a.text) || sets && (shortFlag(a.text, 'x') || shortFlag(a.text, 'a')) {
				return true
			}
		}
	}
	return false
}
