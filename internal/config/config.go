// Package config reads the cippus config: the user config
// ~/.config/cippus/config.toml and the project's .cippus.toml. Lists
// from both files add up. The project config comes with the repository, so
// it may only tighten the protection: an entry there that would weaken it
// has no effect and is reported instead.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/sorokin-vladimir/cippus/internal/shell"
)

// Sources of a config entry.
const (
	UserSource    = "user"
	ProjectSource = "project"
)

// Entry is one pattern and the file it came from.
type Entry struct {
	Pattern string
	Source  string
}

// CommandRule is a rule about a command and the file it came from.
type CommandRule struct {
	Pattern shell.Pattern
	Source  string
}

// What the SessionStart hook does when the host settings lack current rules.
const (
	RulesInstall = "install" // write them and tell the person
	RulesReport  = "report"  // only tell the person what to run
)

// What Codex gets for an ask, since its hooks cannot ask.
const (
	AskDeny  = "deny"
	AskAllow = "allow"
)

// Log retention defaults.
const (
	DefaultLogMaxAgeDays = 30
	DefaultLogMaxSizeMB  = 50
)

// Ignored is an entry of the project config that has no effect.
type Ignored struct {
	Key    string
	Reason string
}

// Reasons an entry of the project config is ignored.
const (
	reasonWeakens  = "only the user config may weaken the protection"
	reasonPersonal = "belongs to the user config"
)

// Values of mask_names.
const (
	NamesOff    = "off"
	NamesOutput = "output"
	NamesAll    = "all"
)

// Values of prompts.
const (
	PromptsBlock = "block"
	PromptsOff   = "off"
)

// Values of destructive.
const (
	DestructiveAsk = "ask"
	DestructiveOff = "off"
)

// Config is the merged cippus configuration.
type Config struct {
	// RulesUpdate is RulesInstall or RulesReport; the project's value wins.
	RulesUpdate string
	// UserRulesUpdateSet tells whether the user config chose a mode, so
	// install asks only once per machine.
	UserRulesUpdateSet bool

	SecretsEnabled bool
	UseDefaults    bool
	Protect        []Entry
	Allow          []Entry
	Readonly       []Entry
	// MaskDocs takes values to mask from protected documentation too. Either
	// config may turn it on.
	MaskDocs bool
	// MaskFailed masks the output of failed commands too, at the price that
	// the host takes them for successful. Only the user config decides.
	MaskFailed bool
	// IgnoreFormats are token formats that are not masked by their look. Only
	// the user config may name them.
	IgnoreFormats []string
	// MaskNames says where values are masked by the name next to them: NamesOff,
	// NamesOutput or NamesAll. A project may only widen it.
	MaskNames string
	// Prompts is PromptsBlock or PromptsOff: whether a message with a secret
	// in it is held back. A project may only turn it on.
	Prompts string

	CommandsEnabled bool
	// DenyCommands must not run, AskCommands only when the person agrees.
	DenyCommands []CommandRule
	AskCommands  []CommandRule
	// AllowCommands run whatever the other two say. Only the user config may
	// name them.
	AllowCommands []shell.Pattern
	// Destructive is DestructiveAsk or DestructiveOff: whether the built-in
	// list of commands that delete for good asks first. A project may only
	// turn it on.
	Destructive string

	// CodexAsk is AskDeny or AskAllow.
	CodexAsk string

	LogMaxAgeDays int
	LogMaxSizeMB  int
	// LogVerbose adds a record of how masking went to every hook call.
	LogVerbose bool

	// Ignored lists the project entries that had no effect.
	Ignored []Ignored
}

type file struct {
	RulesUpdate string `toml:"rules_update"`
	Secrets     struct {
		Enabled     *bool    `toml:"enabled"`
		UseDefaults *bool    `toml:"use_defaults"`
		Protect     []string `toml:"protect"`
		Allow       []string `toml:"allow"`
		Readonly    []string `toml:"readonly"`
		MaskDocs    *bool    `toml:"mask_docs"`
		MaskFailed  *bool    `toml:"mask_failed"`

		IgnoreFormats []string `toml:"ignore_formats"`
		MaskNames     string   `toml:"mask_names"`
		Prompts       string   `toml:"prompts"`
	} `toml:"secrets"`
	Commands struct {
		Enabled *bool    `toml:"enabled"`
		Deny    []string `toml:"deny"`
		Ask     []string `toml:"ask"`
		Allow   []string `toml:"allow"`

		Destructive string `toml:"destructive"`
	} `toml:"commands"`
	Codex struct {
		Ask string `toml:"ask"`
	} `toml:"codex"`
	Log struct {
		MaxAgeDays *int `toml:"max_age_days"`
		MaxSizeMB  *int `toml:"max_size_mb"`
		Verbose    bool `toml:"verbose"`
	} `toml:"log"`
}

func userPath(home string) string {
	return filepath.Join(home, ".config", "cippus", "config.toml")
}

func projectPath(root string) string {
	return filepath.Join(root, ".cippus.toml")
}

// UserPath is the user config file that counts for the given home directory:
// bulkhead's until install has copied it.
func UserPath(home string) string {
	return inUse(userPath(home), bulkheadUserPath(home))
}

// ProjectPath is the project config file that counts for the given project
// root, in the same way.
func ProjectPath(root string) string {
	return inUse(projectPath(root), bulkheadProjectPath(root))
}

// Default is the configuration without any config file.
func Default() Config {
	return Config{
		RulesUpdate:     RulesReport,
		SecretsEnabled:  true,
		UseDefaults:     true,
		MaskFailed:      true,
		MaskNames:       NamesOutput,
		Prompts:         PromptsBlock,
		CommandsEnabled: true,
		Destructive:     DestructiveAsk,
		CodexAsk:        AskDeny,
		LogMaxAgeDays:   DefaultLogMaxAgeDays,
		LogMaxSizeMB:    DefaultLogMaxSizeMB,
	}
}

// Load merges the user and the project config. A missing file is fine; a
// broken one, or one with a key cippus does not know, is an error, so a
// typo never leaves a file unprotected without a word.
//
// Several roots are projects that hold at once; as each may only tighten,
// their configs add up too.
func Load(home string, roots ...string) (Config, error) {
	cfg := Default()
	type layer struct {
		path string
		user bool
	}
	layers := []layer{{UserPath(home), true}}
	for _, root := range roots {
		layers = append(layers, layer{ProjectPath(root), false})
	}
	for _, layer := range layers {
		var f file
		md, err := toml.DecodeFile(layer.path, &f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Config{}, fmt.Errorf("read %s: %w", layer.path, err)
		}
		if undecoded := md.Undecoded(); len(undecoded) > 0 {
			var keys []string
			for _, k := range undecoded {
				keys = append(keys, k.String())
			}
			return Config{}, fmt.Errorf("read %s: unknown key %s", layer.path, strings.Join(keys, ", "))
		}
		if err := cfg.apply(f, layer.user, md); err != nil {
			return Config{}, fmt.Errorf("read %s: %w", layer.path, err)
		}
	}
	return cfg, nil
}

// apply merges one file; user tells the user config from the project's.
func (cfg *Config) apply(f file, user bool, md toml.MetaData) error {
	source := ProjectSource
	if user {
		source = UserSource
	}
	ignore := func(key, reason string) { cfg.Ignored = append(cfg.Ignored, Ignored{key, reason}) }

	switch f.RulesUpdate {
	case "":
	case RulesInstall, RulesReport:
		cfg.RulesUpdate = f.RulesUpdate
		cfg.UserRulesUpdateSet = cfg.UserRulesUpdateSet || user
	default:
		return fmt.Errorf("rules_update is %q, want %q or %q", f.RulesUpdate, RulesInstall, RulesReport)
	}

	s := f.Secrets
	if s.Enabled != nil {
		switch {
		case user:
			cfg.SecretsEnabled = *s.Enabled
		case !*s.Enabled:
			ignore("secrets.enabled", reasonWeakens)
		}
	}
	if s.UseDefaults != nil {
		switch {
		case user:
			cfg.UseDefaults = *s.UseDefaults
		case !*s.UseDefaults:
			ignore("secrets.use_defaults", reasonWeakens)
		}
	}
	if s.MaskDocs != nil {
		switch {
		case user, *s.MaskDocs:
			cfg.MaskDocs = *s.MaskDocs
		default:
			ignore("secrets.mask_docs", reasonWeakens)
		}
	}
	if s.MaskFailed != nil {
		switch {
		case user:
			cfg.MaskFailed = *s.MaskFailed
		case !*s.MaskFailed:
			ignore("secrets.mask_failed", reasonWeakens)
		default:
			ignore("secrets.mask_failed", reasonPersonal)
		}
	}
	if s.MaskNames != "" {
		order := []string{NamesOff, NamesOutput, NamesAll}
		next := slices.Index(order, s.MaskNames)
		switch {
		case next < 0:
			return fmt.Errorf("secrets.mask_names is %q, want %q, %q or %q", s.MaskNames, NamesOutput, NamesAll, NamesOff)
		case user || next > slices.Index(order, cfg.MaskNames):
			cfg.MaskNames = s.MaskNames
		case next < slices.Index(order, cfg.MaskNames):
			ignore("secrets.mask_names", reasonWeakens)
		}
	}
	switch s.Prompts {
	case "":
	case PromptsBlock:
		cfg.Prompts = PromptsBlock
	case PromptsOff:
		if user {
			cfg.Prompts = PromptsOff
		} else {
			ignore("secrets.prompts", reasonWeakens)
		}
	default:
		return fmt.Errorf("secrets.prompts is %q, want %q or %q", s.Prompts, PromptsBlock, PromptsOff)
	}
	if len(s.IgnoreFormats) > 0 {
		if user {
			cfg.IgnoreFormats = s.IgnoreFormats
		} else {
			ignore("secrets.ignore_formats", reasonWeakens)
		}
	}
	for _, p := range s.Protect {
		cfg.Protect = append(cfg.Protect, Entry{p, source})
	}
	for _, p := range s.Readonly {
		cfg.Readonly = append(cfg.Readonly, Entry{p, source})
	}
	if len(s.Allow) > 0 {
		if !user {
			ignore("secrets.allow", reasonWeakens)
		} else {
			for _, p := range s.Allow {
				cfg.Allow = append(cfg.Allow, Entry{p, source})
			}
		}
	}

	if c := f.Commands; c.Enabled != nil {
		switch {
		case user:
			cfg.CommandsEnabled = *c.Enabled
		case !*c.Enabled:
			ignore("commands.enabled", reasonWeakens)
		}
	}
	switch d := f.Commands.Destructive; {
	case d == "":
	case d != DestructiveAsk && d != DestructiveOff:
		return fmt.Errorf("commands.destructive is %q, want %q or %q", d, DestructiveAsk, DestructiveOff)
	case d == DestructiveAsk || user:
		cfg.Destructive = d
	case cfg.Destructive != DestructiveOff:
		ignore("commands.destructive", reasonWeakens)
	}
	for _, list := range []struct {
		key   string
		texts []string
		add   func(shell.Pattern)
	}{
		{"commands.deny", f.Commands.Deny, func(p shell.Pattern) { cfg.DenyCommands = append(cfg.DenyCommands, CommandRule{p, source}) }},
		{"commands.ask", f.Commands.Ask, func(p shell.Pattern) { cfg.AskCommands = append(cfg.AskCommands, CommandRule{p, source}) }},
		{"commands.allow", f.Commands.Allow, func(p shell.Pattern) { cfg.AllowCommands = append(cfg.AllowCommands, p) }},
	} {
		if list.key == "commands.allow" && !user {
			if len(list.texts) > 0 {
				ignore(list.key, reasonWeakens)
			}
			continue
		}
		for _, text := range list.texts {
			p, err := shell.ParsePattern(text)
			if err != nil {
				return fmt.Errorf("%s has %q: %w", list.key, text, err)
			}
			list.add(p)
		}
	}

	switch f.Codex.Ask {
	case "":
	case AskDeny:
		if user {
			cfg.CodexAsk = AskDeny
		}
	case AskAllow:
		if user {
			cfg.CodexAsk = AskAllow
		} else {
			ignore("codex.ask", reasonWeakens)
		}
	default:
		return fmt.Errorf("codex.ask is %q, want %q or %q", f.Codex.Ask, AskDeny, AskAllow)
	}

	if !md.IsDefined("log") {
		return nil
	}
	if !user {
		ignore("log", reasonPersonal)
		return nil
	}
	cfg.LogVerbose = f.Log.Verbose
	for _, v := range []struct {
		key string
		val *int
		dst *int
	}{
		{"log.max_age_days", f.Log.MaxAgeDays, &cfg.LogMaxAgeDays},
		{"log.max_size_mb", f.Log.MaxSizeMB, &cfg.LogMaxSizeMB},
	} {
		if v.val == nil {
			continue
		}
		if *v.val <= 0 {
			return fmt.Errorf("%s is %d, want a positive number", v.key, *v.val)
		}
		*v.dst = *v.val
	}
	return nil
}

// IgnoredKeys lists the keys of the ignored entries, each once.
func (cfg Config) IgnoredKeys() []string {
	var out []string
	for _, i := range cfg.Ignored {
		if !slices.Contains(out, i.Key) {
			out = append(out, i.Key)
		}
	}
	return out
}
