package main

import (
	"os"
	"path/filepath"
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
	r := call(e, "unprotect", "config/vault.dat")
	if r.code != 0 || !strings.Contains(r.stdout, "not protected") {
		t.Fatalf("got %+v", r)
	}
	if strings.Contains(read(t, filepath.Join(root, ".claude/settings.json")), "config/vault.dat") {
		t.Error("the host loses the rule at once, through the ledger")
	}
}

func TestUnprotectOffersAllowForBuiltInRules(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	r := call(e, "unprotect", ".env")
	if r.code != 1 || !strings.Contains(r.stdout, "built-in") || !strings.Contains(r.stdout, "allow = [") {
		t.Fatalf("without a terminal it prints the line: %+v", r)
	}
	e.tty, e.in, e.prompt = true, strings.NewReader("y\n"), &strings.Builder{}
	r = call(e, "unprotect", ".env")
	if r.code != 0 || !strings.Contains(read(t, config.UserPath(e.home)), "allow = [") {
		t.Fatalf("on a terminal it asks and writes the allow: %+v", r)
	}
	if r := call(e, "check", filepath.Join(root, ".env")); r.code != 0 {
		t.Errorf(".env is open now: %+v", r)
	}
}

func TestUnprotectLeavesAWiderGlobAlone(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	projectConfig(t, root, "[secrets]\nprotect = [\"deploy/*.json\"]\n")
	r := call(e, "unprotect", "deploy/a.json")
	if r.code != 1 || !strings.Contains(r.stdout, `"deploy/*.json"`) || !strings.Contains(r.stdout, "covers more") {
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
