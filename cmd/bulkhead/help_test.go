package main

import (
	"strings"
	"testing"
)

func TestHelpOverviewListsEveryCommandByGroup(t *testing.T) {
	e, _ := setup(t)
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		r := call(e, args...)
		if r.code != 0 || !strings.Contains(r.stdout, groupFiles+":") {
			t.Fatalf("%v: got %+v", args, r)
		}
		for _, c := range commands {
			if !strings.Contains(r.stdout, "  "+c.name+" ") {
				t.Errorf("%v: %s is missing", args, c.name)
			}
		}
	}
}

func TestCommandHelp(t *testing.T) {
	e, _ := setup(t)
	for _, args := range [][]string{{"help", "protect"}, {"protect", "--help"}, {"protect", "-h"}, {"protect", "x", "--help"}} {
		r := call(e, args...)
		if r.code != 0 || !strings.Contains(r.stdout, "usage: bulkhead protect") || !strings.Contains(r.stdout, "Examples:") {
			t.Errorf("%v: got %+v", args, r)
		}
	}
	for _, c := range commands {
		if out, err := commandHelp(c.name); err != nil || !strings.HasPrefix(out, "usage: bulkhead "+c.name) {
			t.Errorf("%s: %q %v", c.name, out, err)
		}
	}
	if r := call(e, "help", "nope"); r.code != 2 {
		t.Errorf("an unknown command is an error: %+v", r)
	}
}

func TestHelpAfterDoubleDashIsPartOfTheCommand(t *testing.T) {
	e, _ := setup(t)
	if r := call(e, "check", "--", "ls", "--help"); strings.Contains(r.stdout, "usage:") {
		t.Errorf("--help after -- belongs to the checked command: %q", r.stdout)
	}
}

func TestVersionAndDocs(t *testing.T) {
	e, _ := setup(t)
	for _, v := range []string{"version", "--version", "-v"} {
		if r := call(e, v); r.code != 0 || !strings.HasPrefix(r.stdout, "bulkhead ") {
			t.Errorf("%s: got %+v", v, r)
		}
	}
	if r := call(e, "docs"); r.code != 0 || !strings.Contains(r.stdout, repo+"#readme") || !strings.Contains(r.stdout, "README.ru.md") {
		t.Errorf("got %+v", r)
	}
}

func TestCheckCommandShowsEachModule(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	r := call(e, "check", "--", "cat", ".env")
	if r.code != 1 || !strings.Contains(r.stdout, "secrets: deny by rule \".env\"") {
		t.Errorf("got %+v", r)
	}
	if r := call(e, "check", "--", "go", "test", "./..."); r.code != 0 || r.stdout != "secrets: allow\n" {
		t.Errorf("got %+v", r)
	}
	if r := call(e, "check", "--"); r.code != 2 {
		t.Errorf("an empty command is an error: %+v", r)
	}
}
