package main

import (
	"os"
	"path/filepath"
	"regexp"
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
	if r := call(e, "check", "--", "ls", "--help"); r.code != 0 || r.stdout != "secrets: allow\ncommands: allow\n" {
		t.Errorf("--help after -- belongs to the checked command: %+v", r)
	}
}

func TestVersionAndDocs(t *testing.T) {
	e, _ := setup(t)
	for _, v := range []string{"version", "--version", "-v"} {
		if r := call(e, v); r.code != 0 || !strings.HasPrefix(r.stdout, "bulkhead ") {
			t.Errorf("%s: got %+v", v, r)
		}
	}
	r := call(e, "docs")
	if r.code != 0 || !strings.Contains(r.stdout, repo+"#readme") || !strings.Contains(r.stdout, "README.ru.md") {
		t.Errorf("got %+v", r)
	}
	files := regexp.MustCompile(`/blob/main/(\S+)`).FindAllStringSubmatch(r.stdout, -1)
	if len(files) < 5 {
		t.Errorf("the documents are linked: %q", r.stdout)
	}
	for _, m := range files {
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(m[1]))); err != nil {
			t.Errorf("a link leads nowhere: %v", err)
		}
	}
}

func TestCheckPathShowsEachModule(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	projectConfig(t, root, "[secrets]\nreadonly = [\"policy.yml\"]\n")
	for _, tc := range []struct {
		path, out string
		code      int
	}{
		{".env", ".env: protected by \".env\" (default)\n  secrets: read deny, change deny\n", 1},
		{"policy.yml", "policy.yml: read-only by \"policy.yml\" (project)\n  secrets: read allow, change deny\n", 0},
		{"src/app.go", "src/app.go: not protected\n  secrets: read allow, change allow\n", 0},
		// No rule names it, yet the hook refuses to show it.
		{"/proc/self/environ", "bulkhead: /proc/self/environ holds the environment of a process, secrets included\n  secrets: read deny, change deny\n", 1},
	} {
		if r := call(e, "check", tc.path); r.code != tc.code || r.stdout != tc.out {
			t.Errorf("%s: want exit %d and\n%sgot %+v", tc.path, tc.code, tc.out, r)
		}
	}
}

func TestCheckCommandShowsEachModule(t *testing.T) {
	e, root := setup(t)
	e.cwd = root
	r := call(e, "check", "--", "cat", ".env")
	if r.code != 1 || !strings.Contains(r.stdout, "secrets: deny by rule \".env\"") {
		t.Errorf("got %+v", r)
	}
	if r := call(e, "check", "--", "go", "test", "./..."); r.code != 0 || r.stdout != "secrets: allow\ncommands: allow\n" {
		t.Errorf("got %+v", r)
	}
	if r := call(e, "check", "--"); r.code != 2 {
		t.Errorf("an empty command is an error: %+v", r)
	}
}
