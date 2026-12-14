package native

import (
	"slices"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/config"
	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

func TestGlobalRulesGoToTheLocalFile(t *testing.T) {
	root := project(t)
	s := rules.New(root, root+"/home", rules.DefaultProtect(), rules.DefaultAllow()).
		With([]string{"*.tfvars"}, nil, config.GlobalSource).
		With([]string{"deploy/*.key"}, nil, config.ProjectSource).
		WithReadonly([]string{"~/.config/tele/config.yml"}, config.GlobalSource)
	plan, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, personal := range []string{"Read(**/*.tfvars)", "Edit(**/*.tfvars)", "Edit(~/.config/tele/config.yml)"} {
		if !slices.Contains(plan.Local.Deny, personal) {
			t.Errorf("%s belongs in the local file: %v", personal, plan.Local.Deny)
		}
		if slices.Contains(plan.Claude.Deny, personal) {
			t.Errorf("%s must stay out of the committed file", personal)
		}
	}
	if !slices.Contains(plan.Local.DenyWrite, "~/.config/tele/config.yml") || slices.Contains(plan.Claude.DenyWrite, "~/.config/tele/config.yml") {
		t.Errorf("the sandbox path follows its rule: project %v, local %v", plan.Claude.DenyWrite, plan.Local.DenyWrite)
	}
	for _, shared := range []string{"Read(/deploy/*.key)", "Read(**/.env)", "Edit(/.claude/settings.json)"} {
		if !slices.Contains(plan.Claude.Deny, shared) {
			t.Errorf("%s stays in the committed file", shared)
		}
	}
	for _, e := range plan.Codex {
		if e.Path == "*.tfvars" || e.Path == "**/*.tfvars" {
			t.Errorf("a personal rule stays out of the committed Codex profile: %+v", e)
		}
	}
	if !slices.Contains(plan.SkippedForCodex, "*.tfvars") {
		t.Errorf("the skipped personal rule is reported: %v", plan.SkippedForCodex)
	}
	if len(plan.Local.Ask) != 0 {
		t.Errorf("ask rules are the team's: %v", plan.Local.Ask)
	}
}

func TestSharedRuleWinsOverTheSamePersonalOne(t *testing.T) {
	root := project(t)
	s := rules.New(root, root+"/home", rules.DefaultProtect(), nil).With([]string{".env"}, nil, config.GlobalSource)
	plan, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(plan.Local.Deny, "Read(**/.env)") {
		t.Errorf("a default rule that the team gets anyway is not repeated locally: %v", plan.Local.Deny)
	}
}
