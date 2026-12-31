package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
)

// userConfig is the text of the person's config, empty when there is none.
func userConfig(t *testing.T, e env) string {
	t.Helper()
	data, err := os.ReadFile(config.UserPath(e.home))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

func says(t *testing.T, r result, code int, parts ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("want exit %d, got %+v", code, r)
	}
	for _, p := range parts {
		if !strings.Contains(r.stdout+r.stderr, p) {
			t.Errorf("want %q in %+v", p, r)
		}
	}
}

func TestBanWritesARuleTheHookHolds(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	says(t, call(e, "ban", " git push "), 0, `added "git push" to deny in ~/.config/bulkhead/config.toml`, "every project")
	if d, _ := runs(t, e, root, "claude", "cd x && git push origin"); d != "deny" {
		t.Errorf("got %q", d)
	}
	says(t, call(e, "ban", "--ask", "gh pr merge"), 0, `added "gh pr merge" to ask`)
	if d, _ := runs(t, e, root, "claude", "gh pr merge 5"); d != "ask" {
		t.Errorf("got %q", d)
	}
	if got, want := userConfig(t, e), "[commands]\nask = [\"gh pr merge\"]\ndeny = [\"git push\"]\n"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if _, err := os.Stat(filepath.Join(root, ".bulkhead.toml")); err == nil {
		t.Error("the project config is not touched")
	}
}

func TestBanForTheProject(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	says(t, call(e, "ban", "--project", "npm publish"), 0, `to deny in `, "commit .bulkhead.toml", "0.2.0")
	if got := read(t, filepath.Join(root, ".bulkhead.toml")); got != "[commands]\ndeny = [\"npm publish\"]\n" {
		t.Errorf("got %q", got)
	}
	if got := userConfig(t, e); got != "" {
		t.Errorf("the user config is not touched: %q", got)
	}
	says(t, call(e, "ban", "--user", "npm publish"), 0, "~/.config/bulkhead/config.toml")
	says(t, call(e, "ban", "--user", "--project", "x"), 2, "--user", "--project")
}

func TestBanSaysWhenNoHostHoldsTheRule(t *testing.T) {
	e, _ := setup(t)
	says(t, call(e, "ban", "git push"), 0, "added", "bulkhead install --user")
	says(t, call(e, "ban", "--project", "git push"), 0, "added", "run bulkhead install")
	call(e, "install", "--user", "--host", "claude")
	if r := call(e, "ban", "git stash"); strings.Contains(r.stdout, "install") {
		t.Errorf("a host is set up: %+v", r)
	}
}

// Without the quotes the first word alone would ban the whole program.
func TestBanTakesOneCommandInQuotes(t *testing.T) {
	e, _ := setup(t)
	for _, args := range [][]string{{"ban", "git", "push"}, {"ban"}, {"ban", "git push", "--ask"}, {"unban", "git", "push"}} {
		says(t, call(e, args...), 2, "in quotes")
	}
	for _, rule := range []string{"git push *", "a && b", " ", "git $x"} {
		says(t, call(e, "ban", rule), 2, "write ")
	}
	if got := userConfig(t, e); got != "" {
		t.Errorf("nothing is written: %q", got)
	}
}

func TestBanNextToOtherRules(t *testing.T) {
	const file = "~/.config/bulkhead/config.toml"
	for name, tc := range map[string]struct {
		user, project string
		args          []string
		code          int
		says          []string
		// want is the user config after it; empty when it stays.
		want string
	}{
		"the same rule in other words": {
			user: "[commands]\ndeny = [\"rm -rf\"]\n",
			args: []string{"/bin/rm -f -r"}, says: []string{`"rm -rf"`, file, "nothing to do"},
		},
		"a wider rule": {
			user: "[commands]\ndeny = [\"git stash\"]\n",
			args: []string{"git stash drop"}, says: []string{`"git stash"`, "nothing to do"},
		},
		"already asks": {
			user: "[commands]\nask = [\"git push\"]\n",
			args: []string{"--ask", "git push --tags"}, says: []string{`"git push"`, "nothing to do"},
		},
		"a narrower rule stays": {
			user: "[commands]\ndeny = [\"git push --force\"]\n",
			args: []string{"git push"}, says: []string{"added"},
			want: "[commands]\ndeny = [\"git push --force\", \"git push\"]\n",
		},
		"the long and the short option differ": {
			user: "[commands]\ndeny = [\"git push -f\"]\n",
			args: []string{"git push --force"}, says: []string{"added", "short form"},
			want: "[commands]\ndeny = [\"git push -f\", \"git push --force\"]\n",
		},
		"a rule of the project reaches less far": {
			project: "[commands]\ndeny = [\"git push\"]\n",
			args:    []string{"git push"}, says: []string{"added"},
			want: "[commands]\ndeny = [\"git push\"]\n",
		},
		"from ask to deny": {
			user: "[commands]\nask = [\n  \"git  push\", # mine\n  \"gh pr merge\",\n]\n",
			args: []string{"git push"}, says: []string{"moved", "from ask to deny"},
			want: "[commands]\ndeny = [\"git push\"]\nask = [\n  \"gh pr merge\",\n]\n",
		},
		"from deny to ask is weaker": {
			user: "[commands]\ndeny = [\"git push\"]\n",
			args: []string{"--ask", "git push"}, code: 1,
			says: []string{"nothing written", "only tightens", "weaker", `bulkhead unban "git push"`},
		},
		"a wider ban over an ask": {
			user: "[commands]\ndeny = [\"git\"]\n",
			args: []string{"--ask", "git push"}, code: 1, says: []string{"only tightens", `"git"`},
		},
		"an allow wins over all of it": {
			user: "[commands]\nallow = [\"git stash\"]\n",
			args: []string{"git stash drop"}, code: 1, says: []string{"nothing written", `allow "git stash"`, file},
		},
		"an allow wins over a part": {
			user: "[commands]\nallow = [\"git stash list\", \"gh\"]\n",
			args: []string{"git stash"}, says: []string{"added", `allow "git stash list"`},
			want: "[commands]\ndeny = [\"git stash\"]\nallow = [\"git stash list\", \"gh\"]\n",
		},
		"the module is off": {
			user: "[commands]\nenabled = false\n",
			args: []string{"git push"}, code: 1, says: []string{"nothing written", "enabled = false", file},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, root := setup(t)
			if tc.user != "" {
				writeUserConfig(t, e, tc.user)
			}
			if tc.project != "" {
				projectConfig(t, root, tc.project)
			}
			says(t, call(e, append([]string{"ban"}, tc.args...)...), tc.code, tc.says...)
			want := tc.want
			if want == "" {
				want = tc.user
			}
			if got := userConfig(t, e); got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestUnbanPrintsTheCommandThatTakesTheRuleOut(t *testing.T) {
	e, root := setup(t)
	call(e, "install", "--host", "claude")
	before := "[commands]\ndeny = [\n  \"git push\", # mine\n  \"rm -rf\",\n]\nask = [\"git  push\"]\n"
	writeUserConfig(t, e, before)
	r := call(e, "unban", "git push")
	says(t, r, 0, "nothing has changed yet", "deny and ask in ~/.config/bulkhead/config.toml", "after that: `git push`: no rule covers it")
	if got := userConfig(t, e); got != before {
		t.Fatalf("unban itself changes nothing: %q", got)
	}
	// The agent gets the command to pass on, not to run.
	_, command, _ := strings.Cut(r.stdout, "terminal:\n\n")
	if d, reason := runs(t, e, root, "claude", command); d != "deny" || !strings.Contains(reason, "config.toml") {
		t.Errorf("the hook guards the config against the agent: %q %q", d, reason)
	}
	runPrinted(t, e, r.stdout, "bash")
	if got, want := userConfig(t, e), "[commands]\ndeny = [\n  \"rm -rf\",\n]\n"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if d, _ := runs(t, e, root, "claude", "git push"); d != "" {
		t.Errorf("got %q", d)
	}
}

func TestUnbanTellsWhatStillHolds(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, "[commands]\ndeny = [\"git push\"]\n")
	projectConfig(t, root, "[commands]\nask = [\"git push\"]\n")
	says(t, call(e, "unban", "git push"), 0, "after that: `git push`: asks first by \"git push\" (project)")
}

func TestUnbanOpensForThePersonWhatAWiderRuleCovers(t *testing.T) {
	for name, tc := range map[string]struct {
		user, project, rule string
		says                []string
	}{
		"a wider rule of their own": {
			user: "[commands]\ndeny = [\"git stash\"]\n", rule: "git stash list",
			says: []string{`banned by "git stash" in ~/.config/bulkhead/config.toml`, "covers more"},
		},
		"a rule of the project": {
			project: "[commands]\ndeny = [\"git stash list\"]\n", rule: "git stash list",
			says: []string{`banned by "git stash list" in`, `bulkhead unban --project "git stash list"`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, root := setup(t)
			if tc.user != "" {
				writeUserConfig(t, e, tc.user)
			}
			if tc.project != "" {
				projectConfig(t, root, tc.project)
			}
			r := call(e, "unban", tc.rule)
			says(t, r, 0, append(tc.says, `+allow = ["git stash list"]`)...)
			runPrinted(t, e, r.stdout, "bash")
			if d, _ := runs(t, e, root, "claude", "git stash list"); d != "" {
				t.Errorf("got %q", d)
			}
			says(t, call(e, "unban", tc.rule), 0, `allow "git stash list"`, "nothing to do")
		})
	}
}

func TestUnbanForTheProject(t *testing.T) {
	e, root := setup(t)
	projectConfig(t, root, "[commands]\ndeny = [\"npm publish\", \"git stash\"]\n")
	r := call(e, "unban", "--project", "npm publish")
	says(t, r, 0, "takes \"npm publish\" out of deny", "then commit .bulkhead.toml")
	runPrinted(t, e, r.stdout, "bash")
	if got := read(t, filepath.Join(root, ".bulkhead.toml")); got != "[commands]\ndeny = [\"git stash\"]\n" {
		t.Errorf("got %q", got)
	}
	// An allow has no effect there, so there is nothing to offer.
	r = call(e, "unban", "--project", "git stash list")
	says(t, r, 1, `"git stash"`, "covers more", `bulkhead unban "git stash list"`)
	if strings.Contains(r.stdout, "@@") {
		t.Errorf("got a patch: %+v", r)
	}
}

func TestUnbanWithoutARule(t *testing.T) {
	e, _ := setup(t)
	writeUserConfig(t, e, "[commands]\ndeny = [\"git push --force\"]\n")
	says(t, call(e, "unban", "npm publish"), 0, "`npm publish`: no rule covers it")
	says(t, call(e, "unban", "git push"), 0, "no rule covers it", `"git push --force"`)
	says(t, call(e, "unban", "--project", "git push --force"), 0, "no rule covers it")
}

func TestTheAgentMayBan(t *testing.T) {
	e, root := setup(t)
	writeUserConfig(t, e, pushRules)
	for _, cmd := range []string{`bulkhead ban "git push"`, `bulkhead unban "git push"`} {
		if d, reason := runs(t, e, root, "claude", cmd); d != "" {
			t.Errorf("%s: got %q %q", cmd, d, reason)
		}
	}
}
