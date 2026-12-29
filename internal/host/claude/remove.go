package claude

import (
	"fmt"
	"path/filepath"

	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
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
