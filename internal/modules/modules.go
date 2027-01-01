// Package modules lists the modules bulkhead runs for a project.
package modules

import (
	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/commands"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// Enabled says which modules, and options of theirs, the config turned on.
type Enabled struct {
	Secrets bool
	// MaskDocs masks values of protected documentation too.
	MaskDocs bool
	// IgnoreFormats are token formats the person does not want masked.
	IgnoreFormats []string
	// MaskNames is the mask_names setting; empty for the default.
	MaskNames string
	// DenyCommands, AskCommands and AllowCommands are the rules of the
	// commands module. It runs when there are some, or with Destructive.
	DenyCommands  []config.CommandRule
	AskCommands   []config.CommandRule
	AllowCommands []shell.Pattern
	// Destructive turns on its built-in list.
	Destructive bool
	// Aliases looks up the aliases of the agent's shell; nil without any.
	Aliases func(name string) (string, bool)
}

// All is every module on.
var All = Enabled{Secrets: true}

// Secrets is the secrets module as the config sets it up.
func Secrets(set *rules.Set, home string, on Enabled) *secrets.Module {
	s := secrets.New(set, home).IgnoreFormats(on.IgnoreFormats)
	if on.MaskNames != "" {
		s = s.MaskNames(on.MaskNames)
	}
	if on.MaskDocs {
		s = s.MaskDocs()
	}
	if !on.Secrets {
		s = s.GuardOnly()
	}
	return s
}

// Engine is the engine with the enabled modules for the project whose rule
// set is set; home is the person's home directory. A module turned off keeps
// whatever self-protection it carries.
func Engine(set *rules.Set, home string, on Enabled) core.Engine {
	e := core.Engine{Modules: []core.Module{Secrets(set, home, on)}}
	if len(on.DenyCommands)+len(on.AskCommands) > 0 || on.Destructive {
		m := commands.New(home, on.DenyCommands, on.AskCommands, on.AllowCommands).WithAliases(on.Aliases)
		if on.Destructive {
			m = m.Destructive()
		}
		e.Modules = append(e.Modules, m)
	}
	return e
}
