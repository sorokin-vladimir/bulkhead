package secrets

import "testing"

func TestGitCommandsThatShowOnlyNamesPass(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`git check-ignore .env`,
		`git check-ignore -v -- .env secrets/prod`,
		`git ls-files .env`,
		`git ls-files --error-unmatch .env 2>/dev/null`,
		`git status .env`,
		`git status -s --ignored .env`,
		`git -C src status ../.env`,
		`git rm --cached .env`,
		`git rm -r -q --cached secrets/prod`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
	for _, cmd := range []string{
		// The staged diff, in full and shortened.
		`git status -v .env`,
		`git status -sv .env`,
		`git status --verb .env`,
		// A hash of the content.
		`git ls-files -s .env`,
		`git ls-files --stage .env`,
		`git status --porcelain=v2 .env`,
		// An error may quote the file.
		`git rm --cached --pathspec-from-file=.env`,
		`git rm --cached --pathspec-from-file .env`,
		// The file goes from the disk too.
		`git rm .env`,
		`git rm -f .env`,
		// A setting may name a program to run.
		`git -c core.fsmonitor="cat .env" status .env`,
		`git status $flags .env`,
		`git show HEAD:.env`,
		`git diff .env`,
		`git log -p -- .env`,
		`git add .env`,
		`git restore .env`,
		`git checkout -- .env`,
		`git status > .env`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should be denied: %s", cmd)
		}
	}
}
