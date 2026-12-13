// Package config reads the [secret_guard] section of the sorokin-skills config:
// the global ~/.config/sorokin-skills/config.toml and the project's
// .sorokin-skills.toml. Lists from both files add up.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

// Sources of a config entry.
const (
	GlobalSource  = "global"
	ProjectSource = "project"
)

// Entry is one pattern and the file it came from.
type Entry struct {
	Pattern string
	Source  string
}

// Config is the merged secret-guard configuration.
type Config struct {
	UseDefaults bool
	Protect     []Entry
	Allow       []Entry
	Readonly    []Entry
}

type file struct {
	SecretGuard struct {
		Protect     []string `toml:"protect"`
		Allow       []string `toml:"allow"`
		Readonly    []string `toml:"readonly"`
		UseDefaults *bool    `toml:"use_defaults"`
	} `toml:"secret_guard"`
}

// GlobalPath is the global config file for the given home directory.
func GlobalPath(home string) string {
	return filepath.Join(home, ".config", "sorokin-skills", "config.toml")
}

// ProjectPath is the project config file for the given project root.
func ProjectPath(root string) string {
	return filepath.Join(root, ".sorokin-skills.toml")
}

// Load merges the global and the project config. A missing file is fine; a
// broken one is an error, so protection never falls back silently.
func Load(home, root string) (Config, error) {
	cfg := Config{UseDefaults: true}
	layers := []struct {
		path   string
		source string
	}{
		{GlobalPath(home), GlobalSource},
		{ProjectPath(root), ProjectSource},
	}
	for _, layer := range layers {
		var f file
		_, err := toml.DecodeFile(layer.path, &f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Config{}, fmt.Errorf("read %s: %w", layer.path, err)
		}
		sg := f.SecretGuard
		for _, p := range sg.Protect {
			cfg.Protect = append(cfg.Protect, Entry{p, layer.source})
		}
		for _, p := range sg.Allow {
			cfg.Allow = append(cfg.Allow, Entry{p, layer.source})
		}
		for _, p := range sg.Readonly {
			cfg.Readonly = append(cfg.Readonly, Entry{p, layer.source})
		}
		if sg.UseDefaults != nil {
			cfg.UseDefaults = *sg.UseDefaults
		}
	}
	return cfg, nil
}
