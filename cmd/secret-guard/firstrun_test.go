package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/config"
)

// onTTY gives e a terminal that answers with answer.
func onTTY(e env, answer string) (env, *bytes.Buffer) {
	var asked bytes.Buffer
	e.tty, e.in, e.prompt = true, strings.NewReader(answer), &asked
	return e, &asked
}

func savedMode(t *testing.T, e env) string {
	t.Helper()
	cfg, err := config.Load(e.home, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.GlobalRulesUpdateSet {
		return ""
	}
	return cfg.RulesUpdate
}

func TestFirstInstallAsksOnceAndDefaultsToInstall(t *testing.T) {
	e, _ := setup(t)
	e, asked := onTTY(e, "\n")
	r := call(e, "install", "--host", "claude")
	if r.code != 0 || !strings.Contains(asked.String(), "[Y]") {
		t.Fatalf("got %+v, asked %q", r, asked)
	}
	if savedMode(t, e) != config.RulesInstall || !strings.Contains(r.stdout, "rules_update") {
		t.Errorf("Enter keeps the default and install says where it saved it: %+v", r)
	}
	asked.Reset()
	call(e, "install", "--host", "claude")
	if asked.Len() != 0 {
		t.Errorf("asked again: %q", asked)
	}
}

func TestFirstInstallNoMeansReport(t *testing.T) {
	e, _ := setup(t)
	e, _ = onTTY(e, "n\n")
	call(e, "install", "--host", "claude")
	if got := savedMode(t, e); got != config.RulesReport {
		t.Errorf("got %q", got)
	}
}

func TestInstallWithoutTerminalDoesNotAsk(t *testing.T) {
	e, _ := setup(t)
	if r := call(e, "install", "--host", "claude"); r.code != 0 || savedMode(t, e) != "" {
		t.Errorf("no terminal, no flag: nothing saved, report applies: %+v", r)
	}
	if r := call(e, "install", "--host", "claude", "--rules-update", "install"); r.code != 0 || savedMode(t, e) != config.RulesInstall {
		t.Errorf("the flag works without a terminal: %+v", r)
	}
	if r := call(e, "install", "--host", "claude", "--rules-update", "report"); r.code != 0 || savedMode(t, e) != config.RulesReport {
		t.Errorf("the flag changes an earlier choice: %+v", r)
	}
	if r := call(e, "install", "--host", "claude", "--rules-update", "always"); r.code != 2 {
		t.Errorf("an unknown mode is an error: %+v", r)
	}
}

func TestDryRunDoesNotAsk(t *testing.T) {
	e, _ := setup(t)
	e, asked := onTTY(e, "\n")
	call(e, "install", "--host", "claude", "--dry-run")
	if asked.Len() != 0 || savedMode(t, e) != "" {
		t.Errorf("a dry run neither asks nor saves: %q", asked)
	}
	if _, err := os.Stat(config.GlobalPath(e.home)); err == nil {
		t.Error("no config file is created")
	}
}
