package secrets

import (
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Found is a secret in a message to the agent, without its value.
type Found struct {
	// Line counts from 1.
	Line int
	// What says which secret it is, for the person.
	What string
	// Source is the file, variable or format it is known by. Unlike What it
	// has no name of a key, which comes from the content of a file.
	Source string
	// Format is the name in ignore_formats, for one known by its look alone.
	Format string
}

// Prompt lists the secrets in a message to the agent, each once. A message can
// only be refused whole and there is no way around that, so it looks for less
// than Filter does: of the values it knows only those that are surely secret,
// and no names next to a value.
func (m *Module) Prompt(a core.Action, text string) ([]Found, error) {
	if text == "" || m.guardOnly {
		return nil, nil
	}
	known, err := Secrets(m.set, m.maskDocs, a.Trace)
	if err != nil {
		return nil, err
	}
	known = append(known, EnvSecrets(a.Env)...)
	mask := newMasker(slices.DeleteFunc(known, func(s Secret) bool { return !s.Sure }))
	mask.ignored = m.ignored
	if a.Trace != nil {
		mask.replaced = map[core.Replaced]int{}
	}
	var whole []Secret
	mask.seen = func(s Secret) { whole = append(whole, s) }
	masked, changed := mask.mask(text)
	if a.Trace != nil {
		mask.report(a.Trace)
	}
	if !changed {
		return nil, nil
	}

	var out []Found
	line := 1
	mask.seen = func(s Secret) {
		f := found(s)
		if !slices.ContainsFunc(out, func(o Found) bool { return o.What == f.What }) {
			f.Line = line
			out = append(out, f)
		}
	}
	for l := range strings.SplitSeq(text, "\n") {
		mask.mask(l)
		line++
	}
	if len(out) > 0 {
		return out, nil
	}
	// It goes over several lines, and none of them says so on its own.
	line = 1 + strings.Count(text[:commonPrefix(text, masked)], "\n")
	for _, s := range whole {
		mask.seen(s)
	}
	return out, nil
}

func commonPrefix(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func found(s Secret) Found {
	switch s.Kind {
	case kindFormat:
		return Found{What: "a text of the format " + s.Name, Source: s.Name, Format: s.Name}
	case kindEnv:
		return Found{What: "the variable " + s.Name, Source: s.Name}
	case keys.File:
		return Found{What: "a value from " + s.File, Source: s.File}
	case keys.Host:
		return Found{What: "the password for " + s.Name + " from " + s.File, Source: s.File}
	}
	return Found{What: s.Name + " from " + s.File, Source: s.File}
}

// surelySecret tells a value that nobody writes in a message by chance from
// the name of a service or a region, which a secrets file holds as well.
func surelySecret(v keys.Value) bool {
	return v.Kind != keys.KeyName || secretName(v.Name) || urlPassword(v.Text) != ""
}

func secretName(name string) bool {
	if classify(name) != notSecret {
		return true
	}
	return rules.SecretName.MatchString(name) &&
		!slices.ContainsFunc(wordsOf(name), func(w string) bool { return harmlessWords[w] })
}
