package install

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/native"
	"github.com/sorokin-vladimir/cippus/internal/ojson"
)

// Owned lists the entries of one Claude Code settings file that install
// added itself. Only these may install remove: by their text, its rules
// cannot be told from the same rules written by hand.
type Owned struct {
	Deny      []string `json:"deny,omitempty"`
	Ask       []string `json:"ask,omitempty"`
	DenyWrite []string `json:"denyWrite,omitempty"`
}

// Empty reports whether nothing is owned.
func (o Owned) Empty() bool { return len(o.Deny)+len(o.Ask)+len(o.DenyWrite) == 0 }

// ledgerFile is the on-disk form of Owned.
type ledgerFile struct {
	About string `json:"about"`
	Owned
}

const ledgerAbout = "Written by cippus install: the entries it added to the settings file next to this one, so a later install can remove those the config no longer yields. Do not edit."

// ReadLedger parses a ledger. ok is false when there is none yet.
func ReadLedger(data []byte) (o Owned, ok bool, err error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return Owned{}, false, nil
	}
	var f ledgerFile
	if err := json.Unmarshal(data, &f); err != nil {
		return Owned{}, false, fmt.Errorf("ledger is not valid JSON: %w", err)
	}
	return f.Owned, true, nil
}

// EncodeLedger renders a ledger.
func EncodeLedger(o Owned) []byte {
	out, _ := json.MarshalIndent(ledgerFile{About: ledgerAbout, Owned: o}, "", "  ")
	return append(out, '\n')
}

// Want is what plan puts into a settings file at level. The sandbox paths
// count only at the strict level: below it install leaves the sandbox alone.
func Want(c native.Claude, level Level) Owned {
	w := Owned{Deny: c.Deny, Ask: c.Ask}
	if level == Strict {
		w.DenyWrite = c.DenyWrite
	}
	return w
}

// Adopt is the ledger for a settings file that has none: the entries that
// match want, when hooks of cippus or a predecessor show that install ran
// there before. Without such hooks nothing is adopted, so no hand-written
// rule is ever taken over.
func Adopt(settings []byte, want Owned) Owned {
	obj, err := settingsObject(settings)
	if err != nil || !hasAnyHooks(obj) {
		return Owned{}
	}
	return matching(obj, want)
}

// AdoptLocal is the ledger for a local settings file that has none. That file
// holds no hooks, so the committed one, shared, tells who wrote the rules:
// only secret-guard's hooks count, as cippus, under its old name too, has
// always kept a ledger of what it added. shared must be read before install
// replaces those hooks.
func AdoptLocal(local, shared []byte, want Owned) Owned {
	obj, err := settingsObject(local)
	hooks, hooksErr := settingsObject(shared)
	if err != nil || hooksErr != nil ||
		!anyGroup(hooks, func(g any) bool { return runs(g, predecessors[0].hook) }, hookEvents...) {
		return Owned{}
	}
	return matching(obj, want)
}

// Same counts the entries of a settings file that are the same as those of
// want, whoever wrote them. A file that is not valid has none.
func Same(settings []byte, want Owned) int {
	obj, err := settingsObject(settings)
	if err != nil {
		return 0
	}
	m := matching(obj, want)
	return len(m.Deny) + len(m.Ask) + len(m.DenyWrite)
}

// matching is what a settings file already holds of want.
func matching(obj *ojson.Object, want Owned) Owned {
	return Owned{
		Deny:      intersect(want.Deny, entries(obj, "permissions", "deny")),
		Ask:       intersect(want.Ask, entries(obj, "permissions", "ask")),
		DenyWrite: intersect(want.DenyWrite, entries(obj, "sandbox", "filesystem", "denyWrite")),
	}
}

// Stale lists the owned entries a settings file still holds that want no
// longer has. Below the strict level sandbox paths are not judged.
func Stale(settings []byte, owned, want Owned, level Level) ([]string, error) {
	obj, err := settingsObject(settings)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range keysAt(level) {
		have := entries(obj, k.path...)
		for _, s := range k.get(owned) {
			if !slices.Contains(k.get(want), s) && slices.Contains(have, s) && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// Prune removes from a settings file the owned entries want no longer has.
func Prune(settings []byte, owned, want Owned, level Level) ([]byte, int, error) {
	obj, err := settingsObject(settings)
	if err != nil {
		return nil, 0, err
	}
	removed := 0
	for _, k := range keysAt(level) {
		var drop []string
		for _, s := range k.get(owned) {
			if !slices.Contains(k.get(want), s) {
				drop = append(drop, s)
			}
		}
		if len(drop) == 0 {
			continue
		}
		if parent, ok := obj.Path(k.path[:len(k.path)-1]...); ok {
			removed += parent.RemoveStrings(k.path[len(k.path)-1], drop)
		}
	}
	if removed == 0 {
		return settings, 0, nil
	}
	out, _, err := encode(obj, settings)
	return out, removed, err
}

// Record is the ledger after install: of the old owned entries, those want
// still has; and the entries of want that before lacked, so install added
// them. An entry the person wrote before install stays theirs. Entries the
// final file does not hold drop out. Below the strict level the owned
// sandbox paths are kept as they are.
func Record(before, after []byte, owned, want Owned, level Level) (Owned, error) {
	pre, err := settingsObject(before)
	if err != nil {
		return Owned{}, err
	}
	post, err := settingsObject(after)
	if err != nil {
		return Owned{}, err
	}
	out := owned
	for _, k := range keysAt(level) {
		had, has := entries(pre, k.path...), entries(post, k.path...)
		var list []string
		for _, s := range k.get(want) {
			mine := slices.Contains(k.get(owned), s) || !slices.Contains(had, s)
			if mine && slices.Contains(has, s) && !slices.Contains(list, s) {
				list = append(list, s)
			}
		}
		k.set(&out, list)
	}
	return out, nil
}

type ledgerKey struct {
	path []string
	get  func(Owned) []string
	set  func(*Owned, []string)
}

var (
	denyKey = ledgerKey{[]string{"permissions", "deny"},
		func(o Owned) []string { return o.Deny }, func(o *Owned, s []string) { o.Deny = s }}
	askKey = ledgerKey{[]string{"permissions", "ask"},
		func(o Owned) []string { return o.Ask }, func(o *Owned, s []string) { o.Ask = s }}
	denyWriteKey = ledgerKey{[]string{"sandbox", "filesystem", "denyWrite"},
		func(o Owned) []string { return o.DenyWrite }, func(o *Owned, s []string) { o.DenyWrite = s }}
)

func keysAt(level Level) []ledgerKey {
	if level == Strict {
		return []ledgerKey{denyKey, askKey, denyWriteKey}
	}
	return []ledgerKey{denyKey, askKey}
}

// entries is the string list at path, or nil.
func entries(obj *ojson.Object, path ...string) []string {
	parent, ok := obj.Path(path[:len(path)-1]...)
	if !ok {
		return nil
	}
	return stringList(parent, path[len(path)-1])
}

func intersect(a, b []string) []string {
	var out []string
	for _, s := range a {
		if slices.Contains(b, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// hasAnyHooks reports a hook of cippus or of a predecessor in a settings file.
func hasAnyHooks(obj *ojson.Object) bool {
	return anyGroup(obj, func(g any) bool { return isOurs(g) || isReplaced(g) }, hookEvents...)
}

// runs reports whether a hook group has a command that contains marker.
func runs(group any, marker string) bool {
	g, ok := group.(*ojson.Object)
	if !ok {
		return false
	}
	v, _ := g.Get("hooks")
	handlers, _ := v.([]any)
	for _, h := range handlers {
		if ho, ok := h.(*ojson.Object); ok {
			if cmd, _ := ho.Get("command"); cmd != nil {
				if s, ok := cmd.(string); ok && strings.Contains(s, marker) {
					return true
				}
			}
		}
	}
	return false
}
