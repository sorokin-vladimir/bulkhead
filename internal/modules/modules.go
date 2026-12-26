// Package modules lists the modules bulkhead runs for a project.
package modules

import (
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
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
}

// All is every module on.
var All = Enabled{Secrets: true}

// Engine is the engine with the enabled modules for the project whose rule
// set is set; home is the person's home directory. A module turned off keeps
// whatever self-protection it carries.
func Engine(set *rules.Set, home string, on Enabled) core.Engine {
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
	return core.Engine{Modules: []core.Module{s}}
}
