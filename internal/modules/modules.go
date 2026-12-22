// Package modules lists the modules bulkhead runs for a project.
package modules

import (
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/modules/secrets"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Engine is the engine with every enabled module for the project whose rule
// set is set; home is the person's home directory.
func Engine(set *rules.Set, home string) core.Engine {
	return core.Engine{Modules: []core.Module{secrets.New(set, home)}}
}
