package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/host/claude"
	"github.com/sorokin-vladimir/bulkhead/internal/host/codex"
	"github.com/sorokin-vladimir/bulkhead/internal/install"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
	"github.com/sorokin-vladimir/bulkhead/internal/native"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Check names of the host adapters.
const (
	CheckClaude     = claude.CheckClaude
	CheckCodex      = codex.CheckCodex
	CheckCodexTrust = codex.CheckCodexTrust
	CheckCodexProbe = codex.CheckCodexProbe
)

type fixture struct {
	t         *testing.T
	root      string
	env       Env
	tracked   map[string]bool
	codexHome string
	probe     func(root, rel string) (bool, error)
}

func newFixture(t *testing.T, files ...string) *fixture {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	f := &fixture{t: t, root: root, tracked: map[string]bool{}, codexHome: t.TempDir()}
	for _, name := range files {
		f.write(name, "x")
	}
	// The person uses both hosts.
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	set := rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow())
	f.env = Env{
		Root:    root,
		Home:    home,
		Set:     set,
		Tracked: func(rel string) bool { return f.tracked[filepath.ToSlash(rel)] },
	}
	return f
}

// run runs doctor with both host adapters.
func (f *fixture) run() []Finding {
	e := f.env
	e.Hosts = []host.Adapter{claude.New(), codex.New(f.codexHome, f.probe)}
	return Run(e)
}

// The rules about commands are counted, and a host whose shell aliases cannot
// be read is named: there an alias gets past them.
func TestCommandRulesAreReported(t *testing.T) {
	f := newFixture(t)
	if _, ok := find(f.run(), CheckCommands); ok {
		t.Error("without rules there is nothing to say")
	}
	f.env.DenyCommands, f.env.AskCommands = 2, 1
	x, ok := find(f.run(), CheckCommands)
	if !ok || x.Status != Warn || !strings.Contains(x.Summary, "2 banned, 1 asks first") || !strings.Contains(x.Advice, "Claude Code") {
		t.Errorf("no snapshot: got %+v", x)
	}
	dir := filepath.Join(f.env.Home, ".claude", "shell-snapshots")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot-zsh-a.sh"), []byte("# Snapshot file\n# Aliases\nalias -- g=git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if x, _ := find(f.run(), CheckCommands); x.Status != OK || x.Advice != "" {
		t.Errorf("with a snapshot: got %+v", x)
	}
	f.env.Destructive = true
	if x, _ := find(f.run(), CheckCommands); x.Status != OK || x.Summary != "2 banned, 1 asks first, deleting for good asks first" {
		t.Errorf("with the built-in list: got %+v", x)
	}
	f.env.CommandsOff = true
	if x, _ := find(f.run(), CheckCommands); x.Status != Warn || !strings.Contains(x.Summary, "turned off") {
		t.Errorf("turned off: got %+v", x)
	}
}

// The built-in list is on for everyone, so missing aliases alone are no
// reason to warn.
func TestTheDestructiveListAloneIsReported(t *testing.T) {
	f := newFixture(t)
	f.env.Destructive = true
	if x, ok := find(f.run(), CheckCommands); !ok || x.Status != OK || x.Advice != "" || x.Summary != "deleting for good asks first" {
		t.Errorf("got %+v", x)
	}
}

func (f *fixture) write(rel, text string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) plan() native.Plan {
	f.t.Helper()
	proj, err := modules.Engine(f.env.Set, "", modules.All).Project()
	if err != nil {
		f.t.Fatal(err)
	}
	return native.Build(proj)
}

func (f *fixture) installClaude(level install.Level) {
	f.t.Helper()
	out, _, err := install.Claude(nil, f.plan(), level)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(".claude/settings.json", string(out))
}

func (f *fixture) installCodex() {
	f.t.Helper()
	out, _, err := install.Codex(nil, f.plan())
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(".codex/config.toml", string(out))
}

func find(findings []Finding, check string) (Finding, bool) {
	for _, x := range findings {
		if x.Check == check {
			return x, true
		}
	}
	return Finding{}, false
}

// detail is all a finding says.
func detail(f Finding) string {
	return strings.Join([]string{f.Title, f.Summary, strings.Join(f.Items, ", "), f.Advice, f.Run}, "; ")
}

func expect(t *testing.T, findings []Finding, check string, status Status, words ...string) {
	t.Helper()
	got, ok := find(findings, check)
	if !ok {
		t.Fatalf("no %s finding in %+v", check, findings)
	}
	if got.Status != status {
		t.Errorf("%s: status %v, want %v (%s)", check, got.Status, status, detail(got))
	}
	for _, w := range words {
		if !strings.Contains(detail(got), w) {
			t.Errorf("%s: %q lacks %q", check, detail(got), w)
		}
	}
}

func TestClaudePersonalRulesBelongInTheLocalFile(t *testing.T) {
	f := newFixture(t, ".env")
	f.env.Set = f.env.Set.WithReadonly([]string{"~/.config/tele/config.yml"}, config.UserSource)
	f.installClaude(install.Default)
	expect(t, f.run(), CheckClaude, Fail, "settings.local.json", "install --host claude")

	local, _, err := install.ClaudeLocal(nil, f.plan(), install.Default)
	if err != nil {
		t.Fatal(err)
	}
	f.write(".claude/settings.local.json", string(local))
	expect(t, f.run(), CheckClaude, OK)

	data, _ := os.ReadFile(filepath.Join(f.root, ".claude/settings.json"))
	f.write(".claude/settings.json", strings.Replace(string(data), `"deny": [`, `"deny": ["Edit(~/.config/tele/config.yml)", `, 1))
	expect(t, f.run(), CheckClaude, Fail, "committed", "install --host claude")
}

func TestClaudeNotInstalled(t *testing.T) {
	f := newFixture(t, ".env")
	expect(t, f.run(), CheckClaude, Warn, "install --host claude")
}

func TestClaudeInstalledAtDefaultLevel(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Default)
	expect(t, f.run(), CheckClaude, OK, "default")
}

func TestClaudeStrictLevelIsReported(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Strict)
	expect(t, f.run(), CheckClaude, OK, "strict")
}

func TestClaudeRulesGoStaleWhenAnExpandedFileAppears(t *testing.T) {
	f := newFixture(t, ".env.qa", ".env.example")
	f.env.Set = f.env.Set.With([]string{".env.*"}, nil, "project")
	f.installClaude(install.Default)
	f.write(".env.uat", "x")
	expect(t, f.run(), CheckClaude, Fail, ".env.uat", "install --host claude")
}

func TestClaudeAskRuleMissing(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Default)
	data, err := os.ReadFile(filepath.Join(f.root, ".claude/settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	f.write(".claude/settings.json", strings.Replace(string(data), "mcp__claude-vscode__getTerminalCommands", "SomethingElse", 1))
	expect(t, f.run(), CheckClaude, Fail, "getTerminalCommands", "install --host claude")
}

func TestClaudeHooksMissing(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Default)
	f.write(".claude/settings.json", `{"permissions": {"deny": []}}`)
	expect(t, f.run(), CheckHooks, Fail, "Claude Code", "install --host claude")
}

// An install from an older bulkhead left a hook command without the
// fail-closed wrapper; it still runs, so only doctor can tell.
func TestClaudeHooksOutdated(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Default)
	data, err := os.ReadFile(filepath.Join(f.root, ".claude/settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		group := v["hooks"].(map[string]any)[event].([]any)[0].(map[string]any)
		group["hooks"].([]any)[0].(map[string]any)["command"] = "bulkhead hook --host claude"
	}
	out, _ := json.Marshal(v)
	f.write(".claude/settings.json", string(out))
	expect(t, f.run(), CheckHooks, Fail, "outdated", "install --host claude")
}

func TestHooksPresent(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Default)
	out, _, err := install.CodexHooks(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.write(".codex/hooks.json", string(out))
	expect(t, f.run(), CheckHooks, OK, "/hooks")
}

func TestCodexProfileMissingRules(t *testing.T) {
	f := newFixture(t, ".env")
	f.installCodex()
	f.env.Set = f.env.Set.With([]string{"deploy/**"}, nil, "project")
	expect(t, f.run(), CheckCodex, Fail, "install --host codex")
}

func TestCodexUntrustedProjectIsExplained(t *testing.T) {
	f := newFixture(t, ".env")
	f.installCodex()
	expect(t, f.run(), CheckCodexTrust, Warn, "not trusted", "ignores its .codex/config.toml", "trust the project")
}

func TestCodexProbeCatchesAReadableSecret(t *testing.T) {
	f := newFixture(t, ".env")
	f.installCodex()
	f.trust()
	f.probe = func(_, file string) (bool, error) { return true, nil }
	expect(t, f.run(), CheckCodexProbe, Fail, ".env")
}

func TestCodexProbePasses(t *testing.T) {
	f := newFixture(t, ".env")
	f.installCodex()
	f.trust()
	var probed []string
	f.probe = func(_, file string) (bool, error) { probed = append(probed, file); return false, nil }
	expect(t, f.run(), CheckCodexProbe, OK)
	if len(probed) == 0 || probed[0] != ".env" {
		t.Errorf("probed %v", probed)
	}
}

func TestCodexFullAccessUserIsTold(t *testing.T) {
	f := newFixture(t, ".env")
	f.writeCodexUser("sandbox_mode = \"danger-full-access\"\n")
	expect(t, f.run(), CheckCodex, Warn, "without a sandbox")
}

func TestUncommittedSettingsWarn(t *testing.T) {
	f := newFixture(t, ".env")
	f.installClaude(install.Default)
	expect(t, f.run(), CheckCommitted, Warn, ".claude/settings.json")
	f.tracked[".claude/settings.json"] = true
	expect(t, f.run(), CheckCommitted, OK)
}

// Without a sandbox install writes the hooks for Codex and no profile, so
// they are all there is to commit.
func TestUncommittedCodexHooksWarn(t *testing.T) {
	f := newFixture(t, ".env")
	hooks, _, err := install.CodexHooks(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.write(".codex/hooks.json", string(hooks))
	expect(t, f.run(), CheckCommitted, Warn, ".codex/hooks.json")
	f.tracked[".codex/hooks.json"] = true
	expect(t, f.run(), CheckCommitted, OK)
}

func TestCommittedIsSilentWithNothingToCommit(t *testing.T) {
	f := newFixture(t, ".env")
	if got, ok := find(f.run(), CheckCommitted); ok {
		t.Errorf("no settings yet, nothing to report: %+v", got)
	}
}

func TestUncoveredSecretLookingFiles(t *testing.T) {
	f := newFixture(t, ".env", ".env.uat", "config/db-credentials.json", ".env.example", "src/main.go")
	got, ok := find(f.run(), CheckUncovered)
	if !ok || got.Status != Warn {
		t.Fatalf("got %+v", got)
	}
	for _, w := range []string{".env.uat", "config/db-credentials.json"} {
		if !strings.Contains(detail(got), w) {
			t.Errorf("missing %s in %q", w, detail(got))
		}
	}
	for _, w := range []string{".env.example", "main.go", ".env,"} {
		if strings.Contains(detail(got), w) {
			t.Errorf("%s must not be listed: %q", w, detail(got))
		}
	}
}

func TestDocsAndSourceAboutSecretsAreNotSecrets(t *testing.T) {
	f := newFixture(t,
		"specs/bulkhead.md", "docs/adr/0001-token-as-identity.md", "docs/Passwords.MD", "docs/credentials.rst",
		"internal/hook/tokens.go", "internal/hook/tokens_test.go", "web/PasswordInput.tsx", "web/design-tokens.css",
		"bin/bulkhead", "bin/bulkhead.exe", "notes/bulkhead.txt",
	)
	if got, ok := find(f.run(), CheckUncovered); !ok || got.Status != OK {
		t.Errorf("got %+v", got)
	}
}

func TestFilesThatMayHoldSecretsAreStillReported(t *testing.T) {
	// One project per file: the report lists only the first few.
	for _, name := range []string{
		"token.txt", "passwords.csv", "client_secret.json", "secrets.yaml", "credentials",
		"secrets.py", "secrets.sh", "bulkhead-token.txt", ".env.md",
	} {
		f := newFixture(t, name)
		if got, ok := find(f.run(), CheckUncovered); !ok || got.Status != Warn || !strings.Contains(detail(got), name) {
			t.Errorf("%s must be reported: %+v", name, got)
		}
	}
}

func TestIgnoredFormatThatDoesNotExist(t *testing.T) {
	f := newFixture(t)
	f.env.Formats = []string{"twilio-key", "github-tokn"}
	expect(t, f.run(), CheckConfig, Warn, "github-tokn", "ignore_formats")
	f.env.Formats = []string{"twilio-key", "private-key"}
	if got, ok := find(f.run(), CheckConfig); ok {
		t.Errorf("both exist, got %+v", got)
	}
}

func TestSecretEnvironmentNamesOnly(t *testing.T) {
	f := newFixture(t)
	f.env.Environ = []string{"GITHUB_TOKEN=hunter2", "PATH=/bin", "DB_PASSWORD=x", "OPENAI_API_KEY=y", "HOME=/h"}
	got, ok := find(f.run(), CheckEnvironment)
	if !ok || got.Status != Warn {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(detail(got), "hunter2") {
		t.Fatal("values must never be shown")
	}
	for _, w := range []string{"GITHUB_TOKEN", "DB_PASSWORD", "OPENAI_API_KEY"} {
		if !strings.Contains(detail(got), w) {
			t.Errorf("missing %s", w)
		}
	}
	if strings.Contains(detail(got), "PATH") {
		t.Error("PATH is not a secret")
	}
}

func (f *fixture) trust() {
	f.writeCodexUser("[projects." + quote(f.root) + "]\ntrust_level = \"trusted\"\n")
}

func (f *fixture) writeCodexUser(text string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.codexHome, "config.toml"), []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }
