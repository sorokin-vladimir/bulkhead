package claude

import (
	"fmt"
	"path/filepath"
	"slices"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
	"github.com/sorokin-vladimir/bulkhead/internal/native"
)

// Remove implements host.Adapter.
func (Adapter) Remove(root string) ([]host.Edit, error) {
	shared, err := remove(root, SettingsRel, LedgerRel)
	if err != nil {
		return nil, err
	}
	local, err := remove(root, LocalRel, LocalLedgerRel)
	return append(shared, local...), err
}

// RemoveUser implements host.Adapter.
func (Adapter) RemoveUser(home string) ([]host.Edit, error) {
	return remove(home, SettingsRel, LedgerRel)
}

// Kept is a settings file that Remove or RemoveUser leaves with rules like
// bulkhead's own: install did not add them, so nobody can tell whose they are.
type Kept struct {
	// File is relative to the project, or under ~/ for the person's settings.
	File  string
	Rules int
}

// KeptInProject counts such rules in a project once edits are made.
func KeptInProject(root string, proj core.Projection, edits []host.Edit) []Kept {
	plan := native.Build(proj)
	// Rules of either file may have come into the other by hand.
	want := install.Want(plan.Claude, install.Strict)
	want.Deny = append(slices.Clone(want.Deny), plan.Local.Deny...)
	return kept(root, "", want, edits, SettingsRel, LocalRel)
}

// KeptForUser counts them in the person's own settings.
func KeptForUser(u host.User, edits []host.Edit) []Kept {
	return kept(u.Home, tilde, install.Want(native.BuildUser(u.Projection).Claude, install.Strict), edits, SettingsRel)
}

func kept(root, under string, want install.Owned, edits []host.Edit, rels ...string) []Kept {
	var out []Kept
	for _, rel := range rels {
		data, err := host.ReadFile(root, rel)
		if err != nil {
			continue
		}
		path := filepath.Join(root, rel)
		if i := slices.IndexFunc(edits, func(e host.Edit) bool { return e.Path == path }); i >= 0 {
			data = []byte(edits[i].After)
		}
		if n := install.Same(data, want); n > 0 {
			out = append(out, Kept{File: under + rel, Rules: n})
		}
	}
	return out
}

// remove takes what the ledger lists, and the hooks, out of one settings
// file, and then the ledger, which has to outlive the entries it lists.
func remove(root, rel, ledgerRel string) ([]host.Edit, error) {
	data, err := host.ReadFile(root, rel)
	if err != nil {
		return nil, err
	}
	ledger, err := host.ReadFile(root, ledgerRel)
	if err != nil {
		return nil, err
	}
	owned, _, err := install.ReadLedger(ledger)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ledgerRel, err)
	}
	var out []host.Edit
	if data != nil && (install.AnyHooks(data) || !owned.Empty()) {
		after, err := install.WithoutClaude(data, owned)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		if string(after) != string(data) {
			out = append(out, host.Edit{Path: filepath.Join(root, rel), Before: string(data), After: string(after)})
		}
	}
	if ledger != nil {
		out = append(out, host.Edit{Path: filepath.Join(root, ledgerRel), Own: true})
	}
	return out, nil
}
