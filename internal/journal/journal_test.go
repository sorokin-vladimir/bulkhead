package journal

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

func clock(t time.Time) func() time.Time { return func() time.Time { return t } }

var t0 = time.Date(2026, 12, 22, 14, 3, 0, 0, time.UTC)

func TestOneFilePerSession(t *testing.T) {
	dir := t.TempDir()
	a := Open(dir, "claude", "abc", clock(t0))
	deny := core.Decision{Verdict: core.Deny, Module: "secrets", Rule: ".env", Reason: "protected"}
	if err := a.Decision(core.Action{Tool: "Bash"}, deny, core.Deny, "cat .env", "c1"); err != nil {
		t.Fatal(err)
	}
	// A later call of the same session finds its file, whatever the time.
	later := Open(dir, "claude", "abc", clock(t0.Add(3*time.Hour)))
	if err := later.Decision(core.Action{Tool: "Read"}, deny, core.Deny, ".env", "c2"); err != nil {
		t.Fatal(err)
	}
	if err := Open(dir, "codex", "abc", clock(t0)).Allowed(); err != nil {
		t.Fatal(err)
	}
	sessions, err := Sessions(dir)
	if err != nil {
		t.Fatal(err)
	}
	var claude Session
	for _, s := range sessions {
		if s.Host == "claude" {
			claude = s
		}
	}
	if filepath.Base(claude.Path) != "2026-12-22T1403-claude-abc.jsonl" {
		t.Fatalf("got %+v", sessions)
	}
	records, _ := Read(claude.Path)
	if len(records) != 2 || records[0].Event != "deny" || records[0].Target != "cat .env" || records[1].Tool != "Read" {
		t.Errorf("got %+v", records)
	}
}

func TestAskOutcome(t *testing.T) {
	dir := t.TempDir()
	j := Open(dir, "claude", "s", clock(t0))
	ask := core.Decision{Verdict: core.Ask, Module: "commands", Reason: "force push"}
	if err := j.Decision(core.Action{Tool: "Bash"}, ask, core.Ask, "git push -f", "c1"); err != nil {
		t.Fatal(err)
	}
	if err := j.Ran("c1"); err != nil {
		t.Fatal(err)
	}
	if err := j.Ran("c2"); err != nil {
		t.Fatal(err)
	}
	if err := j.Ran("c1"); err != nil {
		t.Fatal(err)
	}
	s, _ := Sessions(dir)
	records, _ := Read(s[0].Path)
	if len(records) != 2 || records[1].Event != "ask-outcome" || records[1].Call != "c1" || records[1].Outcome != "ran" {
		t.Errorf("one outcome, only for the asked call, only once: %+v", records)
	}
}

func TestAskTheHostCannotShowLeavesNoMarker(t *testing.T) {
	dir := t.TempDir()
	j := Open(dir, "codex", "s", clock(t0))
	ask := core.Decision{Verdict: core.Ask, Reason: "x"}
	if err := j.Decision(core.Action{}, ask, core.Deny, "x", "c1"); err != nil {
		t.Fatal(err)
	}
	s, _ := Sessions(dir)
	records, _ := Read(s[0].Path)
	if records[0].Sent != "deny" {
		t.Errorf("the record says what the host got: %+v", records[0])
	}
	if _, err := os.Stat(filepath.Join(dir, "pending")); err == nil {
		t.Error("no outcome to wait for")
	}
}

func TestAllowedCountsWithoutDetails(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Open(dir, "claude", "s", clock(t0)).Allowed(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := Open(dir, "claude", "s", clock(t0)).Ignored([]string{"secrets.allow"}); err != nil {
		t.Fatal(err)
	}
	s, _ := Sessions(dir)
	if len(s) != 1 || s[0].Allowed != 50 {
		t.Errorf("parallel writes add up: %+v", s)
	}
}

// The count and the records start with the first allowed and the first refused
// call, which seldom fall into one minute.
func TestAllowedCallsAreFoundWhateverMinuteTheyStartIn(t *testing.T) {
	deny := core.Decision{Verdict: core.Deny, Module: "secrets"}
	for name, denied := range map[string]time.Duration{"after": 5 * time.Minute, "before": -5 * time.Minute} {
		dir := t.TempDir()
		at := func(d time.Duration, session string) Journal { return Open(dir, "claude", session, clock(t0.Add(d))) }
		for i := range 3 {
			if err := at(time.Duration(i)*time.Minute, "s").Allowed(); err != nil {
				t.Fatal(err)
			}
		}
		if err := at(denied, "s").Decision(core.Action{}, deny, core.Deny, "x", "c"); err != nil {
			t.Fatal(err)
		}
		if err := at(0, "other").Allowed(); err != nil {
			t.Fatal(err)
		}
		sessions, err := Sessions(dir)
		if err != nil || len(sessions) != 2 {
			t.Fatalf("denied %s: got %+v %v", name, sessions, err)
		}
		for _, s := range sessions {
			want, started := 3, min(0, denied)
			if s.ID == "other" {
				want, started = 1, 0
			}
			if s.Allowed != want || !s.Started.Equal(t0.Add(started)) {
				t.Errorf("denied %s: %s has %d allowed since %v, want %d since %v", name, s.ID, s.Allowed, s.Started, want, t0.Add(started))
			}
		}
	}
}

func TestNoSessionIDGoesToADailyFile(t *testing.T) {
	dir := t.TempDir()
	if err := Open(dir, "claude", "", clock(t0)).Ignored([]string{"x"}); err != nil {
		t.Fatal(err)
	}
	if err := Open(dir, "claude", "../../etc", clock(t0)).Ignored([]string{"x"}); err != nil {
		t.Fatal(err)
	}
	s, _ := Sessions(dir)
	var names []string
	for _, x := range s {
		names = append(names, filepath.Base(x.Path))
	}
	joined := strings.Join(names, " ")
	if !strings.Contains(joined, "nosession-20261222") || strings.Contains(joined, "/") || len(s) != 2 {
		t.Errorf("got %v", names)
	}
}

func TestReadSkipsABrokenLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.jsonl")
	if err := os.WriteFile(p, []byte("{\"event\":\"deny\"}\n{\"event\":\"de"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := Read(p)
	if err != nil || len(records) != 1 {
		t.Errorf("got %+v %v", records, err)
	}
}

func TestClean(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, size int, age time.Duration) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		mod := t0.Add(-age)
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	write("old.jsonl", 10, 40*24*time.Hour)
	write("mid.jsonl", 60, 5*24*time.Hour)
	write("new.jsonl", 60, time.Hour)
	if err := Clean(dir, 30*24*time.Hour, 100, t0); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"old.jsonl": false, "mid.jsonl": false, "new.jsonl": true} {
		_, err := os.Stat(filepath.Join(dir, name))
		if (err == nil) != want {
			t.Errorf("%s kept = %v, want %v", name, err == nil, want)
		}
	}
	if err := Clean(filepath.Join(dir, "missing"), time.Hour, 1, t0); err != nil {
		t.Errorf("a missing folder is nothing to clean: %v", err)
	}
}

func TestCallID(t *testing.T) {
	if CallID("toolu_1", "Bash", nil) != "toolu_1" {
		t.Error("the host's id wins")
	}
	a := CallID("", "Bash", map[string]any{"command": "ls"})
	if a != CallID("", "Bash", map[string]any{"command": "ls"}) || a == CallID("", "Bash", map[string]any{"command": "pwd"}) {
		t.Error("the same call hashes the same, another call differently")
	}
}
