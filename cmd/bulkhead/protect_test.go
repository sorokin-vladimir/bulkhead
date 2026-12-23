package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
)

func writeFile(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProtectAddsTheRuleAndUpdatesTheHost(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	writeFile(t, root, "config/vault.dat", "token")
	call(e, "install", "--host", "claude")
	r := call(e, "protect", "config/vault.dat")
	if r.code != 0 || !strings.Contains(r.stdout, `protected by "config/vault.dat" (project)`) || !strings.Contains(r.stdout, "commit") {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".bulkhead.toml")), `protect = ["config/vault.dat"]`) {
		t.Error("the project config holds the rule")
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "Read(/config/vault.dat)") {
		t.Error("the set-up host gets the rule at once")
	}
	if r := call(e, "protect", "config/vault.dat"); !strings.Contains(r.stdout, "nothing to do") {
		t.Errorf("a second protect changes nothing: %q", r.stdout)
	}
}

// The person who names a file means it, so the built-in exceptions give way;
// a glob keeps them, and an allow of the person's own wins over both.
func TestProtectWithAnExactPathBeatsTheBuiltInAllow(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	writeFile(t, root, "keys/deploy.pub", "ssh-ed25519 AAAA")
	call(e, "install", "--host", "claude")
	r := call(e, "protect", ".env.example")
	if r.code != 0 || !strings.Contains(r.stdout, `.env.example: protected by ".env.example" (project)`) {
		t.Errorf("got %+v", r)
	}
	if d := preDecision(t, e, root, "Read", map[string]any{"file_path": filepath.Join(root, ".env.example")}); d != "deny" {
		t.Errorf("the hook refuses the file: %s", d)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "Read(**/.env.example)") {
		t.Error("the host gets the rule")
	}

	projectConfig(t, root, "[secrets]\nprotect = [\"keys/**\", \".env.example\"]\n")
	if r := call(e, "check", "keys/deploy.pub"); r.code != 0 {
		t.Errorf("a glob leaves public keys open: %+v", r)
	}
	globalConfig(t, e, "[secrets]\nallow = [\".env.example\"]\n")
	if r := call(e, "check", ".env.example"); r.code != 0 {
		t.Errorf("the person's own allow wins: %+v", r)
	}
}

func TestProtectWritesNoRuleAnAllowDefeats(t *testing.T) {
	for _, tc := range []struct{ name, user, path, allow, advice string }{
		{"own allow", "[secrets]\nallow = [\"vault.*\"]\n", "vault.dat", `"vault.*"`, ".config/bulkhead/config.toml"},
		{"built-in allow", "", "*.pub", `"*.pub"`, "name the file"},
	} {
		e, root := setup(t)
		e.cwd = root
		if tc.user != "" {
			globalConfig(t, e, tc.user)
		}
		r := call(e, "protect", tc.path)
		if r.code != 1 || !strings.Contains(r.stdout, tc.allow) || !strings.Contains(r.stdout, tc.advice) {
			t.Errorf("%s: says what opens the file and what to do: %+v", tc.name, r)
		}
		if _, err := os.Stat(filepath.Join(root, ".bulkhead.toml")); err == nil {
			t.Errorf("%s: a rule with no effect is written", tc.name)
		}
		// An allow lifts no read-only rule, so this one has an effect.
		if r := call(e, "protect", "--readonly", tc.path); r.code != 0 {
			t.Errorf("%s: got %+v", tc.name, r)
		}
	}
}

func TestProtectAtTheRootCoversTheNameEverywhere(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	r := call(e, "protect", "vault.dat")
	if !strings.Contains(r.stdout, "does not exist yet") || !strings.Contains(r.stdout, "install --host") {
		t.Errorf("warns about the missing file and the missing host: %q", r.stdout)
	}
	if r := call(e, "check", filepath.Join(root, "deep/vault.dat")); r.code != 1 {
		t.Errorf("the name is protected at any depth: %+v", r)
	}
}

func TestProtectReadonlyAndUser(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	call(e, "protect", "--readonly", "policy.yml")
	if r := call(e, "check", "policy.yml"); !strings.Contains(r.stdout, "read-only") {
		t.Errorf("got %q", r.stdout)
	}
	call(e, "protect", "--user", filepath.Join(root, "mine.dat"))
	cfg := read(t, config.UserPath(e.home))
	if !strings.Contains(cfg, "mine.dat") || strings.Contains(read(t, filepath.Join(root, ".bulkhead.toml")), "mine.dat") {
		t.Errorf("--user writes only the user config: %s", cfg)
	}
}

func TestUnprotectRemovesTheProjectLine(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	writeFile(t, root, "config/vault.dat", "token")
	call(e, "install", "--host", "claude")
	call(e, "protect", "config/vault.dat")
	before := read(t, filepath.Join(root, ".bulkhead.toml"))
	r := call(e, "unprotect", "config/vault.dat")
	if r.code != 0 || !strings.Contains(r.stdout, "nothing has changed yet") || !strings.Contains(r.stdout, "after that: config/vault.dat: not protected") {
		t.Fatalf("got %+v", r)
	}
	if read(t, filepath.Join(root, ".bulkhead.toml")) != before {
		t.Fatal("unprotect itself changes nothing")
	}
	runPrinted(t, e, r.stdout, "bash")
	if r := call(e, "check", "config/vault.dat"); r.code != 0 {
		t.Errorf("the person's command opens it: %+v", r)
	}
	if strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "config/vault.dat") {
		t.Error("the host loses the rule too, through the ledger")
	}
}

// runPrinted runs the command in the output of unprotect as a person would,
// with a bulkhead that is this test binary's code.
func runPrinted(t *testing.T, e env, out, shell string) {
	t.Helper()
	if _, err := exec.LookPath("patch"); err != nil || runtime.GOOS == "windows" {
		t.Skip("no patch here")
	}
	if _, err := exec.LookPath(shell); err != nil {
		t.Skip("no " + shell + " here")
	}
	_, command, ok := strings.Cut(out, "terminal:\n\n")
	command, _, end := strings.Cut(command, "\nEOF\n")
	if !ok || !end {
		t.Fatalf("no command in %q", out)
	}
	log := filepath.Join(t.TempDir(), "calls")
	script := "bulkhead() { echo \"$PWD: $*\" >> " + shellQuoted(log) + "; }\n" + command + "\nEOF\n"
	cmd := exec.Command(shell, "-c", script)
	cmd.Dir = t.TempDir()
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s\n%s", err, data, script)
	}
	data, _ := os.ReadFile(log)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if dir, args, ok := strings.Cut(line, ": "); ok {
			e.cwd = dir
			if r := call(e, strings.Fields(args)...); r.code != 0 {
				t.Fatalf("%s: %+v", args, r)
			}
		}
	}
}

func TestPrintedCommandFitsAnyConfig(t *testing.T) {
	for name, text := range map[string]string{
		"one line":        "[secrets]\nprotect = [\"config/vault.dat\"]\n",
		"many lines":      "# mine\nrules_update = \"report\"\n\n[secrets]\nprotect = [\n  \"a\", # first\n  \"config/vault.dat\",\n]\nmask_docs = true\n\n# the end\n",
		"both lists":      "[secrets]\nprotect = [\"config/vault.dat\", \"b\"]\nmask_docs = true\n\nreadonly = [\"c\", \"config/vault.dat\"]\n",
		"no final break":  "[secrets]\nprotect = [\"b\", \"config/vault.dat\"]",
		"quotes and EOF":  "# it's $HOME `x`\n# EOF\n[secrets]\nprotect = [\"config/vault.dat\", \"it's\"]\n",
		"long, far apart": "[secrets]\nprotect = [\"config/vault.dat\", \"b\"]\n" + strings.Repeat("# x\n", 20) + "readonly = [\"config/vault.dat\"]\n",
	} {
		for _, shell := range []string{"bash", "zsh"} {
			t.Run(name+" "+shell, func(t *testing.T) {
				e, root := setup(t)
				dir := filepath.Join(root, "it's a dir")
				writeFile(t, dir, ".bulkhead.toml", text)
				e.cwd = dir
				want, _, err := config.WithoutPattern(filepath.Join(dir, ".bulkhead.toml"), "config/vault.dat")
				if err != nil {
					t.Fatal(err)
				}
				runPrinted(t, e, call(e, "unprotect", "config/vault.dat").stdout, shell)
				if got := read(t, filepath.Join(dir, ".bulkhead.toml")); got != want.After || strings.Contains(got, "config/vault.dat") {
					t.Errorf("got\n%s\nwant\n%s", got, want.After)
				}
			})
		}
	}
}

func TestUnprotectOffersAllowForBuiltInRules(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	r := call(e, "unprotect", ".env")
	if r.code != 0 || !strings.Contains(r.stdout, "built-in") || !strings.Contains(r.stdout, "+allow = [") {
		t.Fatalf("got %+v", r)
	}
	if _, err := os.Stat(config.UserPath(e.home)); err == nil {
		t.Fatal("unprotect itself writes nothing")
	}
	// The user config does not exist yet, nor its folder.
	runPrinted(t, e, r.stdout, "bash")
	if r := call(e, "check", filepath.Join(root, ".env")); r.code != 0 {
		t.Errorf(".env is open now: %+v", r)
	}
}

func TestUnprotectLeavesAWiderGlobAlone(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	projectConfig(t, root, "[secrets]\nprotect = [\"deploy/*.json\"]\n")
	r := call(e, "unprotect", "deploy/a.json")
	if r.code != 0 || !strings.Contains(r.stdout, `"deploy/*.json"`) || !strings.Contains(r.stdout, "covers more") {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(read(t, filepath.Join(root, ".bulkhead.toml")), "deploy/*.json") {
		t.Error("the glob stays")
	}
}

func TestUnprotectCannotLiftSelfProtection(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	if r := call(e, "unprotect", ".bulkhead.toml"); r.code != 1 || !strings.Contains(r.stdout, "own protection") {
		t.Errorf("got %+v", r)
	}
}
