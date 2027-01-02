package install

import (
	"encoding/json"
	"slices"
	"strings"
)

// predecessor is a program cippus took the place of. Install replaces what it
// left in the host files: two hooks would judge every call, and two Codex
// profiles cannot both be the default.
type predecessor struct {
	name string
	// hook is in each of its hook commands.
	hook                 string
	blockBegin, blockEnd string
}

const bulkhead = "bulkhead"

// predecessors are secret-guard, which cippus grew out of, and bulkhead, as
// cippus was called up to 0.6.3. The hook of bulkhead is told by --host: the
// other tool of that name calls `bulkhead hook --agent`.
var predecessors = []predecessor{
	{"secret-guard", "secret-guard hook",
		"# >>> secret-guard: managed block, edits are overwritten >>>", "# <<< secret-guard <<<"},
	{bulkhead, "bulkhead hook --host ",
		"# >>> bulkhead: managed block, edits are overwritten >>>", "# <<< bulkhead <<<"},
}

// isReplaced reports a hook group of a predecessor.
func isReplaced(group any) bool {
	for _, p := range predecessors {
		if runs(group, p.hook) {
			return true
		}
	}
	return false
}

// Predecessors names the programs whose hooks are in a settings or hooks
// file, or whose block is in a Codex config, or nothing. Either may be nil.
func Predecessors(hooks, codexConfig []byte) string {
	return strings.Join(found(hooks, codexConfig), " and ")
}

// FromBulkhead tells whether one of them is bulkhead.
func FromBulkhead(hooks, codexConfig []byte) bool {
	return slices.Contains(found(hooks, codexConfig), bulkhead)
}

func found(hooks, codexConfig []byte) []string {
	obj, err := settingsObject(hooks)
	var names []string
	for _, p := range predecessors {
		hooked := err == nil && anyGroup(obj, func(g any) bool { return runs(g, p.hook) }, hookEvents...)
		if hooked || strings.Contains(string(codexConfig), p.blockBegin) {
			names = append(names, p.name)
		}
	}
	return names
}

// bulkheadAbout is how a ledger of bulkhead starts. The other tool of that
// name keeps its project config in the same file.
const bulkheadAbout = "Written by bulkhead install"

// ReadBulkheadLedger parses a ledger bulkhead wrote; ok is false for anything
// else.
func ReadBulkheadLedger(data []byte) (o Owned, ok bool) {
	var f ledgerFile
	if json.Unmarshal(data, &f) != nil || !strings.HasPrefix(f.About, bulkheadAbout) {
		return Owned{}, false
	}
	return f.Owned, true
}
