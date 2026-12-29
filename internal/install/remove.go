package install

import (
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/ojson"
)

// WithoutClaude is a Claude Code settings file without bulkhead's hooks and
// the entries it owns, or nothing when no other entry is left. The sandbox
// switch stays as it is: the ledger does not tell who turned it on.
func WithoutClaude(settings []byte, owned Owned) ([]byte, error) {
	obj, err := settingsObject(settings)
	if err != nil {
		return nil, err
	}
	for _, k := range keysAt(Strict) {
		parent, ok := obj.Path(k.path[:len(k.path)-1]...)
		if !ok {
			continue
		}
		last := k.path[len(k.path)-1]
		if parent.RemoveStrings(last, k.get(owned)) > 0 && len(stringList(parent, last)) == 0 {
			parent.Delete(last)
		}
	}
	removeHooks(obj)
	for _, path := range [][]string{{"permissions"}, {"sandbox", "filesystem"}, {"sandbox"}} {
		dropEmpty(obj, path...)
	}
	return leftOver(obj)
}

// WithoutHooks is a Codex hooks file without bulkhead's hooks, or nothing when
// no other entry is left.
func WithoutHooks(data []byte) ([]byte, error) {
	obj, err := settingsObject(data)
	if err != nil {
		return nil, err
	}
	removeHooks(obj)
	return leftOver(obj)
}

// WithoutCodex is a Codex config without bulkhead's blocks.
func WithoutCodex(config []byte) ([]byte, error) {
	rest, _, err := cutBlocks(string(config), blockBegin, blockEnd)
	if err != nil {
		return nil, err
	}
	if rest = strings.Trim(rest, "\n"); rest == "" {
		return nil, nil
	}
	return []byte(rest + "\n"), nil
}

func removeHooks(obj *ojson.Object) {
	hooks, ok := obj.Path("hooks")
	if !ok {
		return
	}
	for _, event := range []string{"PreToolUse", "PostToolUse", "SessionStart"} {
		v, _ := hooks.Get(event)
		groups, _ := v.([]any)
		var kept []any
		for _, g := range groups {
			if !isOurs(g) {
				kept = append(kept, g)
			}
		}
		switch {
		case len(kept) == len(groups):
		case len(kept) == 0:
			hooks.Delete(event)
		default:
			hooks.Set(event, kept)
		}
	}
	dropEmpty(obj, "hooks")
}

// dropEmpty removes the object at path when it holds nothing.
func dropEmpty(obj *ojson.Object, path ...string) {
	parent, ok := obj.Path(path[:len(path)-1]...)
	if !ok {
		return
	}
	last := path[len(path)-1]
	if child, ok := parent.Path(last); ok && child.Empty() {
		parent.Delete(last)
	}
}

func leftOver(obj *ojson.Object) ([]byte, error) {
	if obj.Empty() {
		return nil, nil
	}
	return ojson.Encode(obj)
}
