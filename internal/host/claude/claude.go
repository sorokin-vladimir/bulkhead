// Package claude is the Claude Code adapter: hook protocol, permission
// rules and sandbox paths in .claude/settings.json and its local twin, and
// the ledger of what install wrote there.
package claude

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/install"
	"github.com/sorokin-vladimir/cippus/internal/native"
)

// Files of a project, relative to its root.
const (
	SettingsRel    = ".claude/settings.json"
	LocalRel       = ".claude/settings.local.json"
	LedgerRel      = ".claude/cippus.json"
	LocalLedgerRel = ".claude/cippus.local.json"

	// The ledgers of bulkhead, as cippus was called up to 0.6.3.
	bulkheadLedgerRel      = ".claude/bulkhead.json"
	bulkheadLocalLedgerRel = ".claude/bulkhead.local.json"
)

// Check names in doctor.
const CheckClaude = "claude"

// Adapter is the Claude Code adapter.
type Adapter struct{ host.Host }

// New returns the Claude Code adapter.
func New() Adapter { return Adapter{host.Claude} }

// Title implements host.Adapter.
func (Adapter) Title() string { return "Claude Code" }

// InUse implements host.Adapter.
func (Adapter) InUse(home string) bool { return host.Exists(home, ".claude") }

// Committed implements host.Adapter.
func (Adapter) Committed() []string { return []string{SettingsRel, LedgerRel} }

// SessionDir implements host.Adapter. The cwd of an event follows the agent's
// cd; this variable stays.
func (Adapter) SessionDir(environ []string) string {
	return variable(environ, "CLAUDE_PROJECT_DIR")
}

// variable is the value of name in environ, the last one when it repeats.
func variable(environ []string, name string) string {
	out := ""
	for _, kv := range environ {
		if n, value, _ := strings.Cut(kv, "="); n == name {
			out = value
		}
	}
	return out
}

// file is one settings file with its ledger.
type file struct {
	// under stands before rel in messages.
	under          string
	rel, ledgerRel string
	// oldLedgerRel is the ledger of bulkhead, which install takes over.
	oldLedgerRel string
	// merge adds the plan's entries and hooks to the settings.
	merge func(data []byte) ([]byte, bool, error)
	want  native.Claude
	// adopt is the ledger to start from when there is none.
	adopt func(data []byte, want install.Owned) install.Owned
}

// files are the two settings files; settings is the committed one as it was
// before install changes it.
func files(plan native.Plan, level install.Level, settings []byte) (shared, local file) {
	shared = file{"", SettingsRel, LedgerRel, bulkheadLedgerRel,
		func(d []byte) ([]byte, bool, error) { return install.Claude(d, plan, level) }, plan.Claude,
		install.Adopt}
	local = file{"", LocalRel, LocalLedgerRel, bulkheadLocalLedgerRel,
		func(d []byte) ([]byte, bool, error) { return install.ClaudeLocal(d, plan, level) }, plan.Local,
		func(d []byte, want install.Owned) install.Owned { return install.AdoptLocal(d, settings, want) }}
	return shared, local
}

// result is a settings file and its ledger after one install.
type result struct {
	data, out             []byte
	ledgerData, ledgerOut []byte
	removed               int
	// takenOver tells that the ledger of bulkhead went into this one.
	takenOver bool
}

func (r result) changed() bool       { return string(r.out) != string(r.data) }
func (r result) ledgerChanged() bool { return string(r.ledgerOut) != string(r.ledgerData) }

// bulkheadLedger is what bulkhead's install recorded at rel; ok is false when
// there is no such file or it is not its own.
func bulkheadLedger(root, rel string) (o install.Owned, ok bool) {
	data, err := host.ReadFile(root, rel)
	if err != nil || data == nil {
		return install.Owned{}, false
	}
	return install.ReadBulkheadLedger(data)
}

// reconcile prunes the entries install owns that the plan dropped, merges
// the plan and records what install owns now. It writes nothing.
func reconcile(root string, f file, level install.Level) (result, error) {
	data, err := host.ReadFile(root, f.rel)
	if err != nil {
		return result{}, err
	}
	ledgerData, err := host.ReadFile(root, f.ledgerRel)
	if err != nil {
		return result{}, err
	}
	want := install.Want(f.want, level)
	owned, ok, err := install.ReadLedger(ledgerData)
	if err != nil {
		return result{}, fmt.Errorf("%s: %w", f.under+f.ledgerRel, err)
	}
	takenOver := false
	if !ok {
		if owned, takenOver = bulkheadLedger(root, f.oldLedgerRel); !takenOver {
			owned = f.adopt(data, want)
		}
	}
	pruned, removed, err := install.Prune(data, owned, want, level)
	if err != nil {
		return result{}, fmt.Errorf("%s: %w", f.under+f.rel, err)
	}
	out, _, err := f.merge(pruned)
	if err != nil {
		return result{}, fmt.Errorf("%s: %w", f.under+f.rel, err)
	}
	next, err := install.Record(pruned, out, owned, want, level)
	if err != nil {
		return result{}, fmt.Errorf("%s: %w", f.under+f.rel, err)
	}
	r := result{data: data, out: out, ledgerData: ledgerData, removed: removed, takenOver: takenOver}
	if !next.Empty() || len(ledgerData) > 0 || takenOver {
		r.ledgerOut = install.EncodeLedger(next)
	}
	return r, nil
}

// write saves a reconciled file and its ledger.
func write(root string, f file, r result) error {
	if r.changed() {
		if err := host.WriteFile(root, f.rel, r.out); err != nil {
			return err
		}
	}
	return writeLedger(root, f, r)
}

// writeLedger saves the ledger, and only then drops the one it took over.
func writeLedger(root string, f file, r result) error {
	if r.ledgerChanged() {
		if err := host.WriteFile(root, f.ledgerRel, r.ledgerOut); err != nil {
			return err
		}
	}
	if r.takenOver {
		return os.Remove(filepath.Join(root, filepath.FromSlash(f.oldLedgerRel)))
	}
	return nil
}

// localNeeded tells whether the local file has anything to do: rules from the
// person's config, or old ones install wrote there.
func localNeeded(root string, plan native.Plan) bool {
	_, old := bulkheadLedger(root, bulkheadLocalLedgerRel)
	return old || len(plan.Local.Deny) > 0 || host.Exists(root, LocalLedgerRel)
}

// FromBulkhead implements host.Adapter.
func (Adapter) FromBulkhead(p host.Project) bool { return fromBulkhead(p.Root) }

// FromBulkheadForUser implements host.Adapter.
func (Adapter) FromBulkheadForUser(home string) bool { return fromBulkhead(home) }

func fromBulkhead(root string) bool {
	data, err := host.ReadFile(root, SettingsRel)
	return err == nil && install.FromBulkhead(data, nil)
}

// Install implements host.Adapter.
func (a Adapter) Install(p host.Project, o host.Options) (string, error) {
	plan := native.Build(p.Projection)
	settings, err := host.ReadFile(p.Root, SettingsRel)
	if err != nil {
		return "", err
	}
	shared, local := files(plan, o.Level, settings)
	var report strings.Builder
	todo := []file{shared}
	if localNeeded(p.Root, plan) {
		ok := true
		if !o.DryRun {
			var note string
			if note, ok = keepLocalOut(p.Root); note != "" {
				report.WriteString(note + "\n")
			}
		}
		if ok {
			todo = append(todo, local)
		}
	}
	for _, f := range todo {
		if err := apply(p.Root, f, o.Level, o.DryRun, &report); err != nil {
			return "", err
		}
	}
	return report.String(), nil
}

// apply brings one settings file and its ledger up to date for install.
func apply(root string, f file, level install.Level, dryRun bool, report *strings.Builder) error {
	r, err := reconcile(root, f, level)
	if err != nil {
		return err
	}
	if err := host.Apply(root, f.rel, f.under+f.rel, r.out, r.changed(), dryRun, report); err != nil {
		return err
	}
	if r.removed > 0 {
		fmt.Fprintf(report, "removed %s from %s: the config no longer yields them\n", host.Count(r.removed, "old rule"), f.under+f.rel)
	}
	if dryRun {
		return nil
	}
	if r.takenOver {
		fmt.Fprintf(report, "%s is now %s\n", f.under+f.oldLedgerRel, f.under+f.ledgerRel)
	}
	return writeLedger(root, f, r)
}

// SetUp implements host.Adapter.
func (Adapter) SetUp(p host.Project) bool {
	data, err := host.ReadFile(p.Root, SettingsRel)
	return err == nil && install.AnyHooks(data) || host.Exists(p.Root, LedgerRel) || host.Exists(p.Root, LocalLedgerRel)
}

// Hooks implements host.Adapter.
func (Adapter) Hooks(p host.Project) host.HookState {
	data, err := host.ReadFile(p.Root, SettingsRel)
	switch {
	case err != nil || data == nil:
		return host.HooksAbsent
	case !install.HasHooks(data):
		return host.HooksMissing
	case !install.HooksCurrent(data, "claude"):
		return host.HooksOutdated
	}
	return host.HooksCurrent
}

// Sync implements host.Adapter.
func (a Adapter) Sync(p host.Project, update bool) string {
	data, err := host.ReadFile(p.Root, SettingsRel)
	if err != nil {
		return "cippus: cannot read " + SettingsRel + ": " + err.Error()
	}
	if data == nil {
		return ""
	}
	plan := native.Build(p.Projection)
	missing, err := install.MissingClaude(data, plan.Claude)
	if err != nil {
		return "cippus: " + SettingsRel + " is not valid JSON; rules not checked"
	}
	if !install.HasHooks(data) {
		return ""
	}
	level := install.LevelOf(data)
	shared, local := files(plan, level, data)
	sr, err := reconcile(p.Root, shared, level)
	if err != nil {
		return "cippus: " + err.Error() + "; rules not checked"
	}
	sharedNeeds := host.Changes(len(missing), "rule", len(install.Misplaced(data, plan)), sr.removed, !install.HooksCurrent(data, "claude"))

	var lr result
	var mine string
	if localNeeded(p.Root, plan) {
		localData, err := host.ReadFile(p.Root, LocalRel)
		if err != nil {
			return "cippus: cannot read " + LocalRel + ": " + err.Error()
		}
		own := plan.Local.Deny
		if localData != nil {
			if own, err = install.MissingClaude(localData, plan.Local); err != nil {
				return "cippus: " + LocalRel + " is not valid JSON; rules not checked"
			}
		}
		if lr, err = reconcile(p.Root, local, level); err != nil {
			return "cippus: " + err.Error() + "; rules not checked"
		}
		mine = host.Changes(len(own), "rule", 0, lr.removed, false)
	}
	if sharedNeeds == "" && mine == "" {
		return ""
	}
	if !update {
		var needs []string
		if sharedNeeds != "" {
			needs = append(needs, SettingsRel+" needs "+sharedNeeds)
		}
		if mine != "" {
			needs = append(needs, LocalRel+" needs "+mine)
		}
		return "cippus: " + strings.Join(needs, ", ") + "; run cippus install --host claude"
	}
	var done []string
	if sharedNeeds != "" {
		if err := write(p.Root, shared, sr); err != nil {
			return fmt.Sprintf("cippus: could not update %s (%v); run cippus install --host claude", SettingsRel, err)
		}
		done = append(done, SettingsRel+" ("+sharedNeeds+"; review and commit it)")
	}
	if mine != "" {
		note, ok := keepLocalOut(p.Root)
		if !ok {
			if len(done) > 0 {
				return "cippus updated " + done[0] + "; " + note
			}
			return "cippus: " + note
		}
		if err := write(p.Root, local, lr); err != nil {
			return fmt.Sprintf("cippus: could not update %s (%v); run cippus install --host claude", LocalRel, err)
		}
		done = append(done, LocalRel+" ("+mine+")")
	}
	return "cippus updated " + strings.Join(done, " and ")
}
