package core

// Access is what a path rule leaves the agent.
type Access int

// Accesses.
const (
	// NoAccess bans reading and changing.
	NoAccess Access = iota
	// ReadOnly bans changing and keeps reading open.
	ReadOnly
)

// PathRule is a rule about paths that a host can enforce on its own, before
// any hook runs: a permission rule, a sandbox path, a profile entry. The
// pattern uses the rules package syntax, which the host adapters translate.
type PathRule struct {
	Pattern string
	Access  Access
	// Personal rules come from the user config: they stay out of files the
	// team commits.
	Personal bool
	// Guard rules keep the protection itself in place.
	Guard bool
	// File marks Pattern as one file, relative to the project root, that a
	// module listed in place of the glob From.
	File bool
	From string
}

// Expansion records a glob a module replaced by the files it covered when
// the rules were built, because the glob as a whole would also ban a file
// the config allows. The files must be listed again when new ones appear.
type Expansion struct {
	Pattern string
	Files   []string
}

// Projection is what a module asks the hosts to enforce on their own. It holds
// only what every host can: bans without exceptions. A module lists the files
// in place of a glob that would need one, as it alone knows what a rule covers.
type Projection struct {
	Paths    []PathRule
	Expanded []Expansion
	// HookOnly are the patterns left out for the person to know: no host can
	// hold them here.
	HookOnly []string
}

// Projector is a module with rules a host can enforce natively.
type Projector interface {
	Project() (Projection, error)
}

// UserProjector is a module with rules that mean the same in every folder, so
// a host can enforce them from the person's own settings.
type UserProjector interface {
	ProjectUser() Projection
}

// ProjectUser collects what every module asks the hosts to enforce in all of
// the person's projects, in module order.
func (e Engine) ProjectUser() Projection {
	var out Projection
	for _, m := range e.Modules {
		if p, ok := m.(UserProjector); ok {
			got := p.ProjectUser()
			out.Paths = append(out.Paths, got.Paths...)
			out.HookOnly = append(out.HookOnly, got.HookOnly...)
		}
	}
	return out
}

// Project collects the projections of every module that has one, in module
// order.
func (e Engine) Project() (Projection, error) {
	var out Projection
	for _, m := range e.Modules {
		p, ok := m.(Projector)
		if !ok {
			continue
		}
		got, err := p.Project()
		if err != nil {
			return Projection{}, err
		}
		out.Paths = append(out.Paths, got.Paths...)
		out.Expanded = append(out.Expanded, got.Expanded...)
	}
	return out, nil
}
