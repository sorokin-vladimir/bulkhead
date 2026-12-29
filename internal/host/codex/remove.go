package codex

import (
	"fmt"
	"path/filepath"

	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
)

// Remove implements host.Adapter.
func (Adapter) Remove(root string) ([]host.Edit, error) {
	hooks, err := removeHooks(root, HooksRel)
	if err != nil {
		return nil, err
	}
	config, err := host.ReadFile(root, ConfigRel)
	if err != nil || !install.HasBlock(config) {
		return hooks, err
	}
	after, err := install.WithoutCodex(config)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ConfigRel, err)
	}
	return append(hooks, host.Edit{Path: filepath.Join(root, ConfigRel), Before: string(config), After: string(after)}), nil
}

// RemoveUser implements host.Adapter.
func (a Adapter) RemoveUser(string) ([]host.Edit, error) { return removeHooks(a.home, userHooksRel) }

func removeHooks(dir, rel string) ([]host.Edit, error) {
	data, err := host.ReadFile(dir, rel)
	if err != nil || !install.AnyHooks(data) {
		return nil, err
	}
	after, err := install.WithoutHooks(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	return []host.Edit{{Path: filepath.Join(dir, rel), Before: string(data), After: string(after)}}, nil
}
