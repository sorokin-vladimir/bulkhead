package secrets

import (
	"fmt"
	"os"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// Name is the module's name in decisions, config and the log.
const Name = "secrets"

// Rule names for decisions that no config pattern explains.
const (
	ruleCommand = "command"
	ruleKeys    = "keys"
	ruleWeakens = "weakens"
	ruleStub    = "stub"
)

// Module keeps secret values out of the agent's context: it denies reads of
// protected files and changes to read-only ones, and masks secret values in
// tool output.
type Module struct {
	set  *rules.Set
	home string
	// guardOnly keeps just the self-protection: the person turned the module
	// off, but nothing may switch the protection itself off.
	guardOnly bool
	// maskDocs also takes values from protected documentation.
	maskDocs bool
	// ignored are the formats not to mask by their look.
	ignored map[string]bool
	// names says where values are masked by the name next to them.
	names string
}

// Where values are masked by the name next to them.
const (
	NamesOff    = "off"
	NamesOutput = "output" // in the output of commands and other tools
	NamesAll    = "all"    // in files the agent reads, too
)

// New returns the module for one project's rule set.
func New(set *rules.Set, home string) *Module {
	return &Module{set: set, home: home, names: NamesOutput}
}

// MaskNames returns the module that masks values by the name next to them
// where the setting says.
func (m *Module) MaskNames(where string) *Module {
	out := *m
	out.names = where
	return &out
}

// GuardOnly returns the module turned off but for the self-protection: no
// masking, and the set is expected to hold no protect or read-only rules of
// the config.
func (m *Module) GuardOnly() *Module {
	out := *m
	out.guardOnly = true
	return &out
}

// MaskDocs returns the module that masks values of protected documentation
// too. It changes only what is looked for in output, never what may be read.
func (m *Module) MaskDocs() *Module {
	out := *m
	out.maskDocs = true
	return &out
}

// IgnoreFormats returns the module that does not mask a text only because it
// looks like one of the named formats. A value it knows stays masked.
func (m *Module) IgnoreFormats(names []string) *Module {
	out := *m
	out.ignored = map[string]bool{}
	for _, n := range names {
		out.ignored[n] = true
	}
	return &out
}

// Name implements core.Module.
func (m *Module) Name() string { return Name }

func (m *Module) context(a core.Action) Context {
	return Context{Cwd: a.Cwd, Home: m.home, Set: m.set, Environ: a.Env}
}

// Decide implements core.Module.
func (m *Module) Decide(a core.Action) core.Decision {
	c := m.context(a)
	var d Decision
	switch a.Kind {
	case core.Command:
		if file, ok := keysCall(a.Command); ok {
			d = c.keys(file)
			break
		}
		d = Command(a.Command, c)
	case core.Read:
		for _, p := range a.Paths {
			if d = c.path(p); d.Deny {
				break
			}
		}
	case core.Write:
		for _, p := range a.Paths {
			if d = c.editPath(p); d.Deny {
				break
			}
		}
		if !d.Deny && !m.guardOnly {
			d = c.stubs(a.Paths, a.Written)
		}
	}
	if !d.Deny {
		return core.Decision{}
	}
	rule := d.Rule
	if rule == "" {
		rule = ruleCommand
	}
	return core.Decision{Verdict: core.Deny, Module: Name, Rule: rule, Reason: d.Reason, Private: rule == ruleKeys}
}

// Filter implements core.OutputFilter: it masks the values of protected
// files, of secret-looking environment variables and of well-known token
// formats.
func (m *Module) Filter(a core.Action, out any) (any, bool, error) {
	if out == nil || m.guardOnly {
		return out, false, nil
	}
	secrets, err := Secrets(m.set, m.maskDocs, a.Trace)
	if err != nil {
		return nil, false, err
	}
	mask := newMasker(append(secrets, EnvSecrets(a.Env)...))
	mask.cut = a.Cut
	mask.ignored = m.ignored
	// What a tool shows of a file is mostly code, where a name next to a value
	// says less, and the agent writes back what it read.
	file := a.Kind == core.Read || a.Kind == core.Write
	mask.named = m.names == NamesAll || m.names == NamesOutput && !file
	if a.Trace != nil {
		mask.replaced = map[core.Replaced]int{}
		defer mask.report(a.Trace)
	}
	masked, changed := mask.value(out)
	return masked, changed, nil
}

// keysCall recognises `bulkhead keys FILE`: inside a sandbox the command
// itself cannot read FILE, so the hook, which runs outside it, answers.
func keysCall(cmd string) (string, bool) {
	file, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	if err != nil || len(file.Stmts) != 1 {
		return "", false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 3 {
		return "", false
	}
	var words []string
	for _, w := range call.Args {
		s, ok := shell.Literal(w)
		if !ok {
			return "", false
		}
		words = append(words, s)
	}
	if shell.CommandName(words[0]) != "bulkhead" || words[1] != "keys" {
		return "", false
	}
	return words[2], true
}

// keys denies the call and hands back the key list as the reason.
func (c Context) keys(file string) Decision {
	data, err := os.ReadFile(c.abs(file))
	if err != nil {
		return Decision{Deny: true, Rule: ruleKeys, Reason: "bulkhead keys: " + err.Error()}
	}
	list, err := keys.Parse(c.abs(file), data)
	if err != nil {
		return Decision{Deny: true, Rule: ruleKeys, Reason: fmt.Sprintf("bulkhead keys %s: %v", file, err)}
	}
	return Decision{Deny: true, Rule: ruleKeys, Reason: fmt.Sprintf("bulkhead answered this from outside the sandbox; keys in %s, values withheld:\n%s",
		file, keys.Render(list))}
}
