package antigravity

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/cippus/internal/host"
	"github.com/sorokin-vladimir/cippus/internal/install"
	"github.com/sorokin-vladimir/cippus/internal/ojson"
)

const (
	// HooksRel is the hooks file of a project, relative to its root.
	HooksRel = ".agents/hooks.json"
	// userHooksRel is the person's own, relative to the home directory.
	userHooksRel = ".gemini/config/hooks.json"
)

// CheckAntigravity is the check's name in doctor.
const CheckAntigravity = "antigravity"

// entryName is the hook of cippus in a hooks file, which names its hooks.
const entryName = "cippus"

// bulkheadName is the name cippus had up to 0.6.3, and so its hook. Another
// tool of that name may have put its own there; bulkheadHook tells them apart.
const (
	bulkheadName = "bulkhead"
	bulkheadHook = "bulkhead hook --host " + Name
)

const (
	fix     = "cippus install --host " + Name
	userFix = "cippus install --user --host " + Name
)

// judged are the tools whose calls are looked at before they run.
const judged = "run_command|manage_task|read_file|write_file|edit_file"

// hookTimeout, in seconds, is longer than the hook takes to give up on its
// own: a hook that is cut off lets the call through.
const hookTimeout = 90

// hookCommand refuses by itself when cippus is not there or dies, since the
// host counts that as a hook without an answer and runs the call. The answer
// fits both events.
var hookCommand = func() string {
	answer, _ := json.Marshal(map[string]string{
		"decision": "deny",
		"reason": "cippus gave no answer, so this call is refused. To install it: https://github.com/sorokin-vladimir/cippus. " +
			"To do without it, the person takes its entry out of " + HooksRel + " or ~/" + userHooksRel,
		"overwriteResult": host.Withheld,
	})
	return "cippus hook --host " + Name + " || printf %s '" + string(answer) + "'"
}()

// promptCommand is the one before a call of the model. Without an answer the
// message goes through, as on the other hosts; there is no way to say so.
const promptCommand = "cippus hook --host " + Name + " || echo '{}'"

// Adapter is the Antigravity adapter.
type Adapter struct{}

// New returns the Antigravity adapter.
func New() Adapter { return Adapter{} }

// Title implements host.Adapter.
func (Adapter) Title() string { return "Antigravity" }

// InUse implements host.Adapter. ~/.gemini alone may be of Gemini CLI.
func (Adapter) InUse(home string) bool {
	return host.Exists(home, ".gemini/antigravity-cli") || host.Exists(home, ".gemini/antigravity") || host.Exists(home, ".gemini/antigravity-ide")
}

// Committed implements host.Adapter.
func (Adapter) Committed() []string { return []string{HooksRel} }

// SessionDir implements host.Adapter. The environment does not tell.
func (Adapter) SessionDir([]string) string { return "" }

// Aliases implements host.Adapter.
func (Adapter) Aliases(string, []string) host.Aliases { return host.Aliases{} }

// Begin implements host.Adapter. The output of failed commands comes to the
// hook like any other.
func (Adapter) Begin([]string, bool) error { return nil }

// entry is cippus's hook as this version installs it.
func entry() *ojson.Object {
	handler := func(command string) *ojson.Object {
		h := ojson.NewObject()
		h.Set("type", "command")
		h.Set("command", command)
		h.Set("timeout", json.Number(fmt.Sprint(hookTimeout)))
		return h
	}
	group := func(matcher string) []any {
		g := ojson.NewObject()
		g.Set("matcher", matcher)
		g.Set("hooks", []any{handler(hookCommand)})
		return []any{g}
	}
	e := ojson.NewObject()
	e.Set("PreToolUse", group(judged))
	e.Set("PostToolUse", group("*"))
	e.Set("SessionStart", []any{handler(hookCommand)})
	e.Set(beforeModel, []any{handler(promptCommand)})
	return e
}

// parse reads a hooks file; a missing one holds nothing.
func parse(data []byte) (*ojson.Object, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return ojson.NewObject(), nil
	}
	v, err := ojson.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	return v.(*ojson.Object), nil
}

// hasBulkhead reports the hook of bulkhead in a hooks file.
func hasBulkhead(obj *ojson.Object) bool {
	old, ok := obj.Path(bulkheadName)
	if !ok {
		return false
	}
	text, err := ojson.Encode(old)
	return err == nil && strings.Contains(string(text), bulkheadHook)
}

func fromBulkhead(dir, rel string) bool {
	data, err := host.ReadFile(dir, rel)
	if err != nil {
		return false
	}
	obj, err := parse(data)
	return err == nil && hasBulkhead(obj)
}

// FromBulkhead implements host.Adapter.
func (Adapter) FromBulkhead(p host.Project) bool { return fromBulkhead(p.Root, HooksRel) }

// FromBulkheadForUser implements host.Adapter.
func (Adapter) FromBulkheadForUser(home string) bool { return fromBulkhead(home, userHooksRel) }

// withEntry is a hooks file with cippus's current hook in it, and without the
// one of bulkhead.
func withEntry(data []byte) ([]byte, bool, error) {
	obj, err := parse(data)
	if err != nil {
		return nil, false, err
	}
	if hasBulkhead(obj) {
		obj.Delete(bulkheadName)
	}
	obj.Set(entryName, entry())
	out, err := ojson.Encode(obj)
	return out, string(out) != string(data), err
}

// stateOf tells how a hooks file stands with cippus's hook.
func stateOf(data []byte) host.HookState {
	obj, err := parse(data)
	if err != nil {
		return host.HooksAbsent
	}
	v, ok := obj.Get(entryName)
	if !ok {
		return host.HooksAbsent
	}
	ours, ok := v.(*ojson.Object)
	if !ok {
		return host.HooksMissing
	}
	if on, set := ours.Get("enabled"); set && on != true {
		return host.HooksMissing
	}
	got, err := ojson.Encode(ours)
	want, wantErr := ojson.Encode(entry())
	if err != nil || wantErr != nil || string(got) != string(want) {
		return host.HooksOutdated
	}
	return host.HooksCurrent
}

// onlyHooks is what install says about the other layers.
const onlyHooks = "in Antigravity only the hooks protect; its sandbox is yours to turn on in its own settings\n"

func write(dir, rel, shown string, dryRun bool) (string, error) {
	data, err := host.ReadFile(dir, rel)
	if err != nil {
		return "", err
	}
	out, changed, err := withEntry(data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", shown, err)
	}
	var report strings.Builder
	if err := host.Apply(dir, rel, shown, out, changed, dryRun, &report); err != nil {
		return "", err
	}
	report.WriteString(onlyHooks)
	return report.String(), nil
}

// Install implements host.Adapter.
func (Adapter) Install(p host.Project, o host.Options) (string, error) {
	report, err := write(p.Root, HooksRel, HooksRel, o.DryRun)
	if err == nil && o.Level == install.Strict {
		report += "--strict changes nothing for Antigravity\n"
	}
	return report, err
}

// InstallUser implements host.Adapter.
func (Adapter) InstallUser(u host.User, dryRun bool) (string, error) {
	return write(u.Home, userHooksRel, "~/"+userHooksRel, dryRun)
}

// Hooks implements host.Adapter.
func (Adapter) Hooks(p host.Project) host.HookState { return stateIn(p.Root, HooksRel) }

func stateIn(dir, rel string) host.HookState {
	data, err := host.ReadFile(dir, rel)
	if err != nil {
		return host.HooksAbsent
	}
	return stateOf(data)
}

// SetUp implements host.Adapter.
func (a Adapter) SetUp(p host.Project) bool { return a.Hooks(p) != host.HooksAbsent }

// SetUpForUser implements host.Adapter.
func (Adapter) SetUpForUser(home string) bool { return stateIn(home, userHooksRel) != host.HooksAbsent }

// sync brings an outdated hook up to date. One the person turned off stays as
// it is.
func sync(dir, rel, shown, command string, update bool) string {
	if stateIn(dir, rel) != host.HooksOutdated {
		return ""
	}
	if !update {
		return "cippus: " + shown + " has outdated hooks; run " + command
	}
	if _, err := write(dir, rel, shown, false); err != nil {
		return fmt.Sprintf("cippus: could not update %s (%v); run %s", shown, err, command)
	}
	return "cippus updated the hooks in " + shown
}

// Sync implements host.Adapter.
func (Adapter) Sync(p host.Project, update bool) string {
	return sync(p.Root, HooksRel, HooksRel, fix, update)
}

// SyncUser implements host.Adapter.
func (Adapter) SyncUser(u host.User, update bool) string {
	return sync(u.Home, userHooksRel, "~/"+userHooksRel, userFix, update)
}

// Check implements host.Adapter.
func (a Adapter) Check(p host.Project) []host.Finding {
	return check(p.Root, HooksRel, HooksRel, fix, "hooks in place; only they protect here")
}

// CheckUser implements host.Adapter.
func (a Adapter) CheckUser(u host.User) []host.Finding {
	return check(u.Home, userHooksRel, "~/"+userHooksRel, userFix, "in your user settings, for every project: hooks in place; only they protect here")
}

func check(dir, rel, shown, command, fine string) []host.Finding {
	f := host.Finding{Status: host.OK, Check: CheckAntigravity, Title: Adapter{}.Title(), Summary: fine}
	data, err := host.ReadFile(dir, rel)
	if err == nil {
		_, err = parse(data)
	}
	switch state := stateOf(data); {
	case err != nil:
		f.Status, f.Summary = host.Fail, shown+": "+err.Error()
	case state == host.HooksAbsent:
		f.Status, f.Summary, f.Run = host.Warn, "not set up", command
	case state == host.HooksMissing:
		f.Status, f.Summary, f.Run = host.Fail, "the cippus hook is turned off in "+shown, command
	case state == host.HooksOutdated:
		f.Status, f.Summary, f.Run = host.Fail, "hooks are outdated in "+shown, command
	}
	if fromBulkhead(dir, rel) {
		return []host.Finding{f, {Status: host.Warn, Check: host.CheckLegacy, Title: f.Title,
			Summary: "bulkhead hooks are still in " + shown, Run: command}}
	}
	return []host.Finding{f}
}

// Remove implements host.Adapter.
func (Adapter) Remove(root string) ([]host.Edit, error) { return remove(root, HooksRel) }

// RemoveUser implements host.Adapter.
func (Adapter) RemoveUser(home string) ([]host.Edit, error) { return remove(home, userHooksRel) }

func remove(dir, rel string) ([]host.Edit, error) {
	data, err := host.ReadFile(dir, rel)
	if err != nil {
		return nil, err
	}
	obj, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	if _, ok := obj.Get(entryName); !ok {
		return nil, nil
	}
	obj.Delete(entryName)
	after := ""
	if !obj.Empty() {
		out, err := ojson.Encode(obj)
		if err != nil {
			return nil, err
		}
		after = string(out)
	}
	return []host.Edit{{Path: filepath.Join(dir, filepath.FromSlash(rel)), Before: string(data), After: after}}, nil
}
