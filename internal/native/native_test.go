package native

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

func project(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func set(root string, protect, allow []string) *rules.Set {
	return rules.New(root, filepath.Join(root, "home"), nil, nil).With(protect, allow, "test")
}

func TestClaudeTranslatesEachPatternForm(t *testing.T) {
	root := project(t)
	plan, err := buildSet(set(root, []string{"*.pem", "secrets/**", "~/.aws/credentials", "/etc/app.key"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Read(**/*.pem)", "Edit(**/*.pem)",
		"Read(/secrets/**)",
		"Read(~/.aws/credentials)",
		"Read(//etc/app.key)",
	} {
		if !slices.Contains(plan.Claude.Deny, want) {
			t.Errorf("missing %s in %v", want, plan.Claude.Deny)
		}
	}
}

func TestClaudeProtectsTheGuardConfig(t *testing.T) {
	plan, err := buildSet(set(project(t), nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Edit(**/.bulkhead.toml)", "Edit(/.claude/settings.json)", "Edit(/.claude/settings.local.json)",
		"Edit(~/.claude/settings.json)", "Edit(~/.config/bulkhead/**)", "Edit(/.codex/**)", "Edit(/.git/hooks/**)",
		"Edit(~/.codex/config.toml)", "Edit(~/.codex/hooks.json)",
		"Edit(/.claude/bulkhead.json)", "Edit(/.claude/bulkhead.local.json)",
	} {
		if !slices.Contains(plan.Claude.Deny, want) {
			t.Errorf("missing %s", want)
		}
	}
	if !slices.Contains(plan.Claude.DenyWrite, "./.bulkhead.toml") {
		t.Errorf("sandbox must deny writes to the guard config: %v", plan.Claude.DenyWrite)
	}
}

// The VS Code extension can read the integrated terminal, which no Read rule
// or hook filters, so a `cat .env` typed there would reach the agent unasked.
func TestClaudeAsksBeforeReadingTheVSCodeTerminal(t *testing.T) {
	plan, err := buildSet(set(project(t), nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.Claude.Ask, "mcp__claude-vscode__getTerminalCommands") {
		t.Errorf("ask = %v", plan.Claude.Ask)
	}
}

func TestCodexTranslatesProjectPatterns(t *testing.T) {
	root := project(t)
	plan, err := buildSet(set(root, []string{".env", "secrets/**", "~/.aws/credentials"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []Entry{{".env", "deny"}, {"**/.env", "deny"}, {"secrets/**", "deny"}} {
		if !slices.Contains(plan.Codex, want) {
			t.Errorf("missing %+v in %+v", want, plan.Codex)
		}
	}
	if !slices.Contains(plan.SkippedForCodex, "~/.aws/credentials") {
		t.Errorf("home patterns stay out of the project profile: %+v", plan)
	}
}

func TestCodexKeepsItsConfigReadOnly(t *testing.T) {
	plan, err := buildSet(set(project(t), nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []Entry{{".codex", "read"}, {".git/hooks", "read"}, {".bulkhead.toml", "read"}} {
		if !slices.Contains(plan.Codex, want) {
			t.Errorf("missing %+v", want)
		}
	}
}

func TestReadonlyTranslatesEachPatternForm(t *testing.T) {
	root := project(t)
	s := set(root, nil, nil).WithReadonly([]string{"~/.config/tele/config.yml", "deploy/*.json", "policy.toml", "/etc/app.conf"}, "test")
	plan, err := buildSet(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Edit(~/.config/tele/config.yml)", "Edit(/deploy/*.json)", "Edit(**/policy.toml)", "Edit(//etc/app.conf)"} {
		if !slices.Contains(plan.Claude.Deny, want) {
			t.Errorf("missing %s in %v", want, plan.Claude.Deny)
		}
	}
	for _, rule := range plan.Claude.Deny {
		if rule == "Read(~/.config/tele/config.yml)" || rule == "Read(/deploy/*.json)" {
			t.Errorf("read-only files stay readable: %s", rule)
		}
	}
	for _, want := range []string{"~/.config/tele/config.yml", "./policy.toml", "/etc/app.conf"} {
		if !slices.Contains(plan.Claude.DenyWrite, want) {
			t.Errorf("missing %s in denyWrite %v", want, plan.Claude.DenyWrite)
		}
	}
	if want := (Entry{"policy.toml", "read"}); !slices.Contains(plan.Codex, want) {
		t.Errorf("missing %+v in %+v", want, plan.Codex)
	}
	if want := []string{"deploy/*.json", "**/policy.toml"}; !slices.Equal(plan.ReadonlyGlobs, want) {
		t.Errorf("left to the hook in Codex: got %v, want %v", plan.ReadonlyGlobs, want)
	}
	for _, want := range []string{"~/.config/tele/config.yml", "/etc/app.conf"} {
		if !slices.Contains(plan.SkippedForCodex, want) {
			t.Errorf("%s stays out of the project profile: %+v", want, plan.SkippedForCodex)
		}
	}
	if slices.Contains(plan.SkippedForCodex, "~/.claude/settings.json") {
		t.Error("self-protection is not reported as left out")
	}
}

func TestProtectWinsOverReadonlyInCodex(t *testing.T) {
	root := project(t)
	plan, err := buildSet(set(root, []string{"policy.toml"}, nil).WithReadonly([]string{"policy.toml"}, "test"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range plan.Codex {
		if e.Path == "policy.toml" && e.Access != "deny" {
			t.Errorf("a protected path stays denied: %+v", plan.Codex)
		}
	}
}

func TestOverlappingGlobExpandsToExistingFiles(t *testing.T) {
	root := project(t, ".env.qa", "apps/web/.env.prod", ".env.example", "node_modules/x/.env.zzz")
	plan, err := buildSet(set(root, []string{".env.*"}, []string{".env.example"}))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(plan.Claude.Deny, "Read(**/.env.*)") {
		t.Error("an overlapping glob must not reach the host: it would block .env.example")
	}
	for _, want := range []string{"Read(/.env.qa)", "Read(/apps/web/.env.prod)"} {
		if !slices.Contains(plan.Claude.Deny, want) {
			t.Errorf("missing %s in %v", want, plan.Claude.Deny)
		}
	}
	if slices.Contains(plan.Claude.Deny, "Read(/.env.example)") {
		t.Error(".env.example is allowed")
	}
	if slices.Contains(plan.Claude.Deny, "Read(/node_modules/x/.env.zzz)") {
		t.Error("node_modules is not walked")
	}
	for _, want := range []Entry{{".env.qa", "deny"}, {"apps/web/.env.prod", "deny"}} {
		if !slices.Contains(plan.Codex, want) {
			t.Errorf("missing %+v", want)
		}
	}
	if len(plan.Expanded) != 1 || plan.Expanded[0].Pattern != ".env.*" {
		t.Errorf("the expansion is reported: %+v", plan.Expanded)
	}
}

func TestGlobWithoutOverlapStaysAGlob(t *testing.T) {
	root := project(t, "a.pem", "README.md")
	plan, err := buildSet(set(root, []string{"*.pem"}, []string{".env.example"}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.Claude.Deny, "Read(**/*.pem)") || len(plan.Expanded) != 0 {
		t.Errorf("got %+v", plan)
	}
}
