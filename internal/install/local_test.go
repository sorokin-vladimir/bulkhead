package install

import (
	"slices"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/native"
)

func personalPlan() native.Plan {
	p := plan()
	p.Local = native.Claude{
		Deny:      []string{"Edit(~/.config/tele/config.yml)"},
		DenyWrite: []string{"~/.config/tele/config.yml"},
	}
	return p
}

func TestClaudeLocalHoldsOnlyPersonalRules(t *testing.T) {
	out, changed, err := ClaudeLocal(nil, personalPlan(), Default)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(out)
	if !strings.Contains(s, "Edit(~/.config/tele/config.yml)") {
		t.Errorf("missing the personal rule:\n%s", s)
	}
	for _, shared := range []string{"Read(**/.env)", "hooks", "sandbox", "ask"} {
		if strings.Contains(s, shared) {
			t.Errorf("%s belongs in the committed file only:\n%s", shared, s)
		}
	}
	strict, _, _ := ClaudeLocal(nil, personalPlan(), Strict)
	if !strings.Contains(string(strict), `"denyWrite"`) || strings.Contains(string(strict), `"enabled"`) {
		t.Errorf("strict adds the sandbox path, the committed file turns the sandbox on:\n%s", strict)
	}
	again, changed, _ := ClaudeLocal(out, personalPlan(), Default)
	if changed || string(again) != s {
		t.Error("a second run changes nothing")
	}
	mine := `{"permissions": {"allow": ["Bash(npm test)"]}}`
	merged, _, _ := ClaudeLocal([]byte(mine), personalPlan(), Default)
	if !strings.Contains(string(merged), "Bash(npm test)") {
		t.Errorf("the person's own entries stay:\n%s", merged)
	}
}

func TestClaudeMovesPersonalRulesOutOfTheCommittedFile(t *testing.T) {
	src := `{"permissions": {"deny": ["Edit(~/.config/tele/config.yml)", "my own rule"]},
"sandbox": {"enabled": true, "allowUnsandboxedCommands": false, "filesystem": {"denyWrite": ["~/.config/tele/config.yml", "./mine"]}}}`
	out, _, err := Claude([]byte(src), personalPlan(), Strict)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "tele") {
		t.Errorf("the personal rule leaves the committed file:\n%s", s)
	}
	if !strings.Contains(s, "my own rule") || !strings.Contains(s, "./mine") {
		t.Errorf("other entries stay:\n%s", s)
	}
	plain, _, _ := Claude([]byte(`{"permissions": {"deny": ["x"]}}`), personalPlan(), Default)
	if strings.Contains(string(plain), "sandbox") {
		t.Errorf("moving rules out adds no sandbox section:\n%s", plain)
	}
}

func TestMisplacedListsPersonalRulesInTheCommittedFile(t *testing.T) {
	src := `{"permissions": {"deny": ["Edit(~/.config/tele/config.yml)", "Read(**/.env)"]}}`
	got := Misplaced([]byte(src), personalPlan())
	if !slices.Equal(got, []string{"Edit(~/.config/tele/config.yml)"}) {
		t.Errorf("got %v", got)
	}
	if Misplaced([]byte(`{}`), personalPlan()) != nil {
		t.Error("nothing to move")
	}
}

func TestMissingChecksTheFileItIsGiven(t *testing.T) {
	missing, err := MissingClaude([]byte(`{}`), personalPlan().Local)
	if err != nil || !slices.Equal(missing, []string{"Edit(~/.config/tele/config.yml)"}) {
		t.Errorf("got %v %v", missing, err)
	}
}
