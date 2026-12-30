package commands

import (
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

func pattern(t *testing.T, text string) shell.Pattern {
	t.Helper()
	p, err := shell.ParsePattern(text)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func rules(t *testing.T, source string, texts ...string) []config.CommandRule {
	t.Helper()
	var out []config.CommandRule
	for _, text := range texts {
		out = append(out, config.CommandRule{Pattern: pattern(t, text), Source: source})
	}
	return out
}

func decide(m *Module, cmd string) core.Decision {
	return m.Decide(core.Action{Kind: core.Command, Command: cmd, Cwd: "/work/app", Env: []string{"PUSH=push", "HOME=/home/anna"}})
}

func expect(t *testing.T, m *Module, want core.Verdict, cmds ...string) {
	t.Helper()
	for _, cmd := range cmds {
		if d := decide(m, cmd); d.Verdict != want {
			t.Errorf("%s: got %s, want %s", cmd, d.Verdict, want)
		}
	}
}

func TestABannedCommandIsDeniedHoweverItIsWritten(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push", "git stash"), nil, nil)
	expect(t, m, core.Deny,
		`git push`,
		`git push origin main`,
		`git push --force`,
		`git -C ../lib push`,
		`git -c user.name=x --no-pager push`,
		`git --git-dir=/x/.git push`,
		`git --git-dir /x/.git push`,
		`/usr/bin/git push`,
		`"git" 'push'`,
		`g=git; $g push`,
		`git $PUSH`,
		`git add . && git push`,
		`make test || git push`,
		`(cd ../lib; git push)`,
		`if true; then git push; fi`,
		`time git push`,
		`x=$(git push 2>&1)`,
		`sh -c 'git push'`,
		`bash -lc "cd ../lib && git push"`,
		`eval "git push"`,
		`echo "git push" | sh`,
		"bash <<EOF\ngit push\nEOF",
		`sudo git push`,
		`sudo -u anna git push`,
		`env GIT_TRACE=1 git push`,
		`GIT_TRACE=1 git push`,
		`timeout 30 git push`,
		`nohup git push &`,
		`echo origin | xargs git push`,
		`find . -name .git -execdir git push \;`,
		`command git push`,
		`trap 'git push' EXIT`,
		`trap -- "cd /x; git push" INT TERM`,
		`ssh build git push`,
		`ssh -p 22 anna@build git push`,
		`flock /tmp/lock git push`,
		`flock -w 10 /tmp/lock git push`,
		`watch git push`,
		`watch -n 5 git push`,
		`git stash`,
		`git stash pop`,
	)
	expect(t, m, core.Allow,
		`git status`,
		`trap - EXIT`,
		`trap cleanup EXIT`,
		`ssh git push`,
		`ssh build ls git push`,
		`git -C push status`,
		`git --no-pager log push`,
		`git log --grep push`,
		`git commit -m "git push"`,
		`git commit -m "ready to push"`,
		`echo "git push"`,
		`grep -rn "git push" docs`,
		`gh pr view 5`,
		`git config push.default current`,
		`ls git push`,
		`bulkhead check -- git push`,
		`go test ./...`,
	)
}

func TestFlagsOfARuleMayStandAnywhere(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push --force", "rm -rf", "terraform apply -auto-approve"), nil, nil)
	expect(t, m, core.Deny,
		`git push --force`,
		`git push origin main --force`,
		`git push --force=true origin`,
		`rm -rf build`,
		`rm -fr build`,
		`rm -r -f build`,
		`rm -rfv build`,
		`rm build -rf`,
		`terraform -chdir=prod apply -auto-approve`,
	)
	expect(t, m, core.Allow,
		`git push`,
		`git push -f`,
		`git push --force-with-lease`,
		`git push -- --force`,
		`rm -r build`,
		`rm -f x`,
		`rm --recursive --force x`,
		`terraform apply`,
	)
}

func TestARuleOfOneWordBansTheProgram(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "sudo", "terraform"), nil, nil)
	expect(t, m, core.Deny, `sudo ls`, `ls && sudo -n true`, `terraform`, `terraform plan`)
	expect(t, m, core.Allow, `ls sudo`, `man terraform`)
}

func TestWordsAfterOptionsOfOtherPrograms(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "kubectl delete", "gh pr merge"), nil, nil)
	expect(t, m, core.Deny,
		`kubectl delete pod x`,
		`kubectl -n prod delete pod x`,
		`kubectl --context=prod delete pod x`,
		`gh pr merge 5`,
		`gh pr --repo acme/app merge 5`,
		`gh -R acme/app pr merge 5`,
	)
	expect(t, m, core.Allow, `kubectl get pods`, `kubectl get pods delete`, `gh pr list`, `gh merge pr`)
}

func TestTheVerdictComesFromTheList(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push --force"), rules(t, config.UserSource, "git push", "gh pr merge"),
		[]shell.Pattern{pattern(t, "git push --dry-run")})
	expect(t, m, core.Ask, `git push`, `gh pr merge 5`)
	expect(t, m, core.Deny, `git push --force`, `git push; git push --force`)
	expect(t, m, core.Allow, `git push --dry-run`)
}

// What an allow opens is that command alone, not the line it stands in.
func TestAllowOpensOneCommand(t *testing.T) {
	m := New("/home/anna", rules(t, config.ProjectSource, "git stash", "sudo"), nil, []shell.Pattern{pattern(t, "git stash list"), pattern(t, "sudo")})
	expect(t, m, core.Allow, `git stash list`, `git -C ../lib stash list -p`, `sudo ls`)
	expect(t, m, core.Deny, `git stash`, `git stash list && git stash drop`, `sudo git stash`)
}

func TestACommandThatCannotBeToldIsHeldByTheRule(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push"), rules(t, config.UserSource, "gh pr merge"), nil)
	d := decide(m, `git "$cmd"`)
	if d.Verdict != core.Deny || !strings.Contains(d.Reason, "Write it out") {
		t.Errorf("got %s %q", d.Verdict, d.Reason)
	}
	expect(t, m, core.Deny, `git $(cat cmd.txt)`, `git --no-pager "$cmd"`, `git "$cmd" origin`)
	expect(t, m, core.Ask, `gh pr "$cmd" 5`)
	expect(t, m, core.Allow,
		`git -C "$dir" status`,
		`git commit -m "$msg"`,
		`git --git-dir="$dir" log`,
		`$tool push`,
		`"$cmd"`,
		`ls "$dir"`,
	)
}

func TestTextThatIsNoShellSyntaxIsSearchedForTheWords(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push"), nil, nil)
	expect(t, m, core.Deny, `git push && (`, `if true; git push`)
	expect(t, m, core.Allow, `git status && (`)
}

func TestTheReasonTellsTheAgentToStop(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push"), rules(t, config.UserSource, "gh pr merge"), nil)
	d := decide(m, `git push origin main`)
	for _, want := range []string{"bulkhead: ", "`git push`", "the user's own rule", "Do not look for another way", "Tell the user"} {
		if !strings.Contains(d.Reason, want) {
			t.Errorf("no %q in %q", want, d.Reason)
		}
	}
	if d.Rule != "git push" || d.Module != Name {
		t.Errorf("got %+v", d)
	}
	if d := decide(m, `gh pr merge 5`); !strings.Contains(d.Reason, "`gh pr merge` needs your approval") {
		t.Errorf("got %q", d.Reason)
	}
	m = New("/home/anna", rules(t, config.ProjectSource, "git push"), nil, nil)
	if d := decide(m, `git push`); !strings.Contains(d.Reason, "a rule of this project") || strings.Contains(d.Reason, "own rule") {
		t.Errorf("got %q", d.Reason)
	}
}

func TestOnlyCommandsAreJudged(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push"), nil, nil)
	for _, kind := range []core.Kind{core.Read, core.Write, core.Other} {
		if d := m.Decide(core.Action{Kind: kind, Command: "git push", Paths: []string{"git push"}}); d.Verdict != core.Allow {
			t.Errorf("kind %d: got %s", kind, d.Verdict)
		}
	}
}

// A line that nests too deeply to follow may hold anything.
func TestTooDeepIsDenied(t *testing.T) {
	m := New("/home/anna", rules(t, config.UserSource, "git push"), nil, nil)
	expect(t, m, core.Deny, strings.Repeat("eval ", 40)+"ls")
}
