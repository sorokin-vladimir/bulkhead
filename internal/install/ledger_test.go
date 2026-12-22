package install

import (
	"slices"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/native"
)

// cycle runs one install the way the Claude adapter does: prune what the
// config dropped, merge the plan, record what install now owns.
func cycle(t *testing.T, settings []byte, owned Owned, plan native.Plan) ([]byte, Owned) {
	t.Helper()
	want := Want(plan.Claude, Default)
	pruned, _, err := Prune(settings, owned, want, Default)
	if err != nil {
		t.Fatal(err)
	}
	merged, _, err := Claude(pruned, plan, Default)
	if err != nil {
		t.Fatal(err)
	}
	next, err := Record(pruned, merged, owned, want, Default)
	if err != nil {
		t.Fatal(err)
	}
	return merged, next
}

func denyOf(t *testing.T, settings []byte) []string {
	t.Helper()
	obj, err := settingsObject(settings)
	if err != nil {
		t.Fatal(err)
	}
	return entries(obj, "permissions", "deny")
}

func planWith(deny ...string) native.Plan {
	return native.Plan{Claude: native.Claude{Deny: deny}}
}

func TestRuleDroppedFromConfigLeavesSettings(t *testing.T) {
	data, owned := cycle(t, nil, Owned{}, planWith("Read(/deploy/a.json)", "Edit(/deploy/a.json)"))
	if len(owned.Deny) != 2 {
		t.Fatalf("install owns what it added: %+v", owned)
	}
	data, owned = cycle(t, data, owned, planWith())
	if got := denyOf(t, data); len(got) != 0 {
		t.Errorf("rules the config no longer yields must go: %v", got)
	}
	if !owned.Empty() {
		t.Errorf("the ledger forgets them too: %+v", owned)
	}
}

func TestHandWrittenRulesStay(t *testing.T) {
	mine := []byte(`{"permissions":{"deny":["Bash(rm -rf:*)","Edit(**/.env)"]}}`)
	data, owned := cycle(t, mine, Owned{}, planWith("Edit(**/.env)", "Read(**/.env)"))
	if slices.Contains(owned.Deny, "Edit(**/.env)") {
		t.Errorf("a rule that was there before install stays the person's: %+v", owned)
	}
	data, _ = cycle(t, data, owned, planWith())
	got := denyOf(t, data)
	if !slices.Contains(got, "Bash(rm -rf:*)") || !slices.Contains(got, "Edit(**/.env)") || slices.Contains(got, "Read(**/.env)") {
		t.Errorf("only install's own rule goes: %v", got)
	}
}

func TestRuleTheConfigNeedsAgainComesBackAsOwned(t *testing.T) {
	data, owned := cycle(t, []byte(`{"permissions":{"deny":["Edit(**/.env)"]}}`), Owned{}, planWith("Edit(**/.env)"))
	// The person deletes their own rule; the config still yields it.
	data = []byte(strings.Replace(string(data), `"Edit(**/.env)"`, ``, 1))
	data, owned = cycle(t, data, owned, planWith("Edit(**/.env)"))
	if !slices.Contains(owned.Deny, "Edit(**/.env)") || !slices.Contains(denyOf(t, data), "Edit(**/.env)") {
		t.Errorf("install puts it back and owns it now: %+v", owned)
	}
}

func TestAdoptNeedsHooks(t *testing.T) {
	want := Owned{Deny: []string{"Read(**/.env)"}}
	bare := []byte(`{"permissions":{"deny":["Read(**/.env)","Bash(x)"]}}`)
	if got := Adopt(bare, want); !got.Empty() {
		t.Errorf("without hooks nothing is adopted: %+v", got)
	}
	for _, hook := range []string{"exec bulkhead hook --host claude", "exec secret-guard hook --host claude"} {
		s := []byte(`{"permissions":{"deny":["Read(**/.env)","Bash(x)"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"` + hook + `"}]}]}}`)
		got := Adopt(s, want)
		if !slices.Equal(got.Deny, []string{"Read(**/.env)"}) {
			t.Errorf("%s: entries matching the plan are adopted, others not: %+v", hook, got)
		}
	}
}

func TestStaleListsOwnedEntriesOnly(t *testing.T) {
	s := []byte(`{"permissions":{"deny":["Read(/a)","Read(/b)","Bash(x)"]}}`)
	got, err := Stale(s, Owned{Deny: []string{"Read(/a)", "Read(/gone)"}}, Owned{}, Default)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"Read(/a)"}) {
		t.Errorf("got %v", got)
	}
}

func TestSandboxPathsAreLeftAloneBelowStrict(t *testing.T) {
	s := []byte(`{"sandbox":{"filesystem":{"denyWrite":["./x"]}}}`)
	owned := Owned{DenyWrite: []string{"./x"}}
	out, n, err := Prune(s, owned, Owned{}, Default)
	if err != nil || n != 0 || string(out) != string(s) {
		t.Errorf("default level must not touch the sandbox: %s %d %v", out, n, err)
	}
	next, err := Record(s, s, owned, Owned{}, Default)
	if err != nil || !slices.Equal(next.DenyWrite, owned.DenyWrite) {
		t.Errorf("default level keeps owned sandbox paths: %+v", next)
	}
	if _, n, _ := Prune(s, owned, Owned{}, Strict); n != 1 {
		t.Error("strict level prunes them")
	}
}

func TestLedgerRoundTrip(t *testing.T) {
	o := Owned{Deny: []string{"Read(/a)"}, Ask: []string{"x"}}
	got, ok, err := ReadLedger(EncodeLedger(o))
	if err != nil || !ok || !slices.Equal(got.Deny, o.Deny) || !slices.Equal(got.Ask, o.Ask) {
		t.Errorf("got %+v %v %v", got, ok, err)
	}
	if _, ok, _ := ReadLedger(nil); ok {
		t.Error("no file is no ledger")
	}
	if _, _, err := ReadLedger([]byte("{")); err == nil {
		t.Error("a broken ledger is an error")
	}
}
