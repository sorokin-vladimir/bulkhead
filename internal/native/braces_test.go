package native

import (
	"slices"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

func TestBracesBecomeOneRuleEach(t *testing.T) {
	for pattern, want := range map[string][]string{
		"config/{a,b}.yml":      {"config/a.yml", "config/b.yml"},
		"config/{a,b{1,2}}.yml": {"config/a.yml", "config/b1.yml", "config/b2.yml"},
		"{x,y}/{a,b}":           {"x/a", "x/b", "y/a", "y/b"},
		"config/a{,.bak}":       {"config/a", "config/a.bak"},
		// The pattern has a slash, so b stands at the root, not at any depth.
		"{config/a,b}": {"config/a", "b"},
		// Not alternatives: escaped, in a character class, without an end.
		`config/\{a,b\}`: {`config/\{a,b\}`},
		"config/[{,}]":   {"config/[{,}]"},
		"config/{a,b":    {"config/{a,b"},
	} {
		plan := Build(core.Projection{Paths: []core.PathRule{{Pattern: pattern}}})
		var got []string
		for _, e := range plan.Codex {
			got = append(got, e.Path)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: Codex got %v, want %v", pattern, got, want)
		}
		var claude []string
		for _, p := range want {
			claude = append(claude, "Read(/"+p+")", "Edit(/"+p+")")
		}
		if !slices.Equal(plan.Claude.Deny, claude) {
			t.Errorf("%s: Claude Code got %v, want %v", pattern, plan.Claude.Deny, claude)
		}
	}
}

func TestTooManyBracesStayOnePattern(t *testing.T) {
	pattern := "x/" + strings.Repeat("{a,b}", 40)
	plan := Build(core.Projection{Paths: []core.PathRule{{Pattern: pattern}}})
	if len(plan.Codex) != 1 || plan.Codex[0].Path != pattern {
		t.Errorf("got %d entries", len(plan.Codex))
	}
}

func TestAPersonalPatternWithBracesIsNamedAsWritten(t *testing.T) {
	root := project(t)
	s := set(root, nil, nil).With([]string{"~/keys/{a,b}.txt", "{c,d}.txt"}, nil, config.UserSource)
	plan, err := buildSet(s)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"~/keys/{a,b}.txt", "{c,d}.txt"}; !slices.Equal(plan.SkippedForCodex, want) {
		t.Errorf("got %v, want %v", plan.SkippedForCodex, want)
	}
	for _, want := range []string{"Read(~/keys/a.txt)", "Read(~/keys/b.txt)", "Read(**/c.txt)", "Read(**/d.txt)"} {
		if !slices.Contains(plan.Local.Deny, want) {
			t.Errorf("missing %s in %v", want, plan.Local.Deny)
		}
	}
}
