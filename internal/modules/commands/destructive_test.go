package commands

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// place is a home with a project under git in it, next to a folder for
// temporary files. The tests themselves run in one, so the module is told of
// this one only.
type place struct {
	t               *testing.T
	m               *Module
	home, root, tmp string
}

func newPlace(t *testing.T) place {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := place{t: t, home: filepath.Join(base, "home"), tmp: filepath.Join(base, "tmp")}
	p.root = filepath.Join(p.home, "app")
	p.write("home/app/.gitignore", "node_modules/\ndist/\ndata/\n*.pyc\n")
	p.write("tmp/work/a.txt", "x")
	p.git("init", "-q")
	p.m = New(p.home, nil, nil, nil).Destructive()
	p.m.temps = []string{p.tmp}
	return p
}

func (p place) write(rel, text string) {
	p.t.Helper()
	file := filepath.Join(filepath.Dir(p.home), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

// git runs in the project of the place and nowhere else: under a git hook the
// environment may name the repository the tests are run from. The settings of
// whoever runs them, such as signing, stay out too.
func (p place) git(args ...string) {
	p.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = p.root
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "GIT_") }),
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// slashTmp is the temporary folder as a command line has it: a shell drops the
// backslashes of Windows.
func (p place) slashTmp() string { return filepath.ToSlash(p.tmp) }

func (p place) decide(cmd string) core.Decision {
	return p.m.Decide(core.Action{Kind: core.Command, Command: cmd, Cwd: p.root,
		Env: []string{"HOME=" + p.home, "PATH=" + os.Getenv("PATH"), "WORK=" + filepath.Join(p.tmp, "work")}})
}

func (p place) expect(want core.Verdict, cmds ...string) {
	p.t.Helper()
	for _, cmd := range cmds {
		if d := p.decide(cmd); d.Verdict != want {
			p.t.Errorf("%s: got %s, want %s: %s", cmd, d.Verdict, want, d.Reason)
		}
	}
}

func (p place) says(cmd string, want ...string) {
	p.t.Helper()
	d := p.decide(cmd)
	for _, w := range want {
		if d.Verdict != core.Ask || !strings.Contains(d.Reason, w) {
			p.t.Errorf("%s: no %q in %s %q", cmd, w, d.Verdict, d.Reason)
		}
	}
}

func TestDeletingWhatGitDoesNotHaveAsksFirst(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	p.write("home/app/notes/deep/b.md", "x")
	p.write("home/app/data/local.db", "x")
	p.says(`rm -rf notes`, "bulkhead: `rm -rf notes` deletes notes for good: 2 files that git does not have. Allow it?")
	// Being ignored by git does not mean that a build makes it again.
	p.says(`rm -rf data`, "deletes data for good: 1 file that git does not have")
	p.says(`rm -rf notes data gone`, "deletes notes, data for good: 3 files")
	p.says(`find notes -name '*.md' -delete`, "`find notes -name *.md -delete` deletes files in notes for good")
}

func TestWhatIsCommittedIsDeletedWithoutAQuestion(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/src/main.go", "x")
	p.write("home/app/src/deep/b.go", "x")
	p.write("home/app/src/node_modules/a.js", "x")
	p.git("add", ".")
	p.says(`rm -rf src`, "uncommitted changes in 2 files")
	p.git("-c", "user.name=Anna", "-c", "user.email=anna@example.com", "commit", "-q", "-m", "x")
	p.expect(core.Allow, `rm -rf src`, `rm -rf src/deep`, `rm -rf src/*`, `cd src && rm -rf deep`, `find src -name '*.go' -delete`)

	p.write("home/app/src/main.go", "changed")
	p.says(`rm -rf src`, "deletes src for good: uncommitted changes in 1 file. Allow it?")
	p.expect(core.Allow, `rm -rf src/deep`)
	p.write("home/app/src/new.go", "x")
	p.says(`rm -rf src`, "1 file that git does not have and uncommitted changes in 1 file")
}

func TestADeletionIsSeenHoweverItIsWritten(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	p.expect(core.Ask,
		`rm -r notes`,
		`rm -R notes`,
		`rm -fr notes`,
		`rm -f -r notes`,
		`rm --recursive notes`,
		`rm notes -rf`,
		`rm -rf -- notes`,
		`rm -rf notes/`,
		`rm -rf ./notes`,
		`rm -rf "$PWD/notes"`,
		`rm -rf ~/app/notes`,
		`rm -rf node_modules notes`,
		`rm -rf {notes,dist}`,
		`rm -rf note*`,
		`rm -rf notes/*`,
		`rm -rf n**`,
		`/bin/rm -rf notes`,
		`sudo rm -rf notes`,
		`true && rm -rf notes`,
		`sh -c 'rm -rf notes'`,
		`d=notes; rm -rf $d`,
		`for d in dist notes; do rm -rf "$d"; done`,
		`cd .. && rm -rf app/notes`,
		`(cd dist); rm -rf notes`,
		`x=$(cd dist && pwd); rm -rf notes`,
		`pushd dist; popd; rm -rf notes`,
		`cd nowhere; rm -rf notes`,
		`find notes -delete`,
		`find ./notes -type f -delete`,
		`find -L notes -delete`,
		`find . -name '*.md' -delete`,
		`find -name '*.md' -delete`,
	)
	p.expect(core.Allow,
		`rm notes/a.md`,
		`rm -f notes/a.md`,
		`find notes -name '*.md'`,
		`echo rm -rf notes`,
		`git commit -m "rm -rf notes"`,
		`ls notes`,
		`rm -rf gone`,
	)
}

func TestWhatTheTextDoesNotTellAsksFirst(t *testing.T) {
	p := newPlace(t)
	p.says(`rm -rf "$dir"`, "`rm -rf ...`: the text does not tell what it deletes. Allow it?")
	p.expect(core.Ask,
		`rm -rf "$dir/build"`,
		`rm -rf $(cat list)`,
		`rm -rf ~anna/x`,
		`cat list | xargs rm -rf`,
		`cat list | xargs rm -rf gone`,
		`ls | xargs -I % rm -rf %`,
		`ls | xargs -I% rm -rf ./%`,
		`find . -name dist -exec rm -rf {} +`,
		`cd "$dir" && rm -rf gone`,
		`cd - && rm -rf gone`,
		`rm -rf gone && (`,
	)
	p.says(`ssh build rm -rf /srv/gone`, "another machine")
	p.says(`docker exec app sh -c 'rm -rf /srv/gone'`, "container")
	p.expect(core.Allow, `ssh build ls; rm -rf gone`, `ls | xargs rm -f`)
}

func TestTemporaryFilesAreDeletedWithoutAQuestion(t *testing.T) {
	p := newPlace(t)
	p.expect(core.Allow,
		`rm -rf `+p.slashTmp()+`/work`,
		`rm -rf `+p.slashTmp()+`/*`,
		`cd `+p.slashTmp()+` && rm -rf work`,
		`rm -rf "$WORK"`,
		`find `+p.slashTmp()+`/work -delete`,
		`d=$(mktemp -d); rm -rf "$d"`,
		`d="$(mktemp -d -t app)" && trap 'rm -rf "$d"' EXIT && ls "$d"`,
		`cd "$(mktemp -d)" && mkdir x && rm -rf x`,
	)
	p.says(`rm -rf `+p.slashTmp(), "the whole folder for temporary files")
	p.says(`find `+p.slashTmp()+` -name 'x*' -delete`, "the whole folder for temporary files")
	// TMPDIR counts, unless it holds the home folder.
	own := filepath.Join(filepath.Dir(p.home), "own")
	p.write("own/x/a", "x")
	decide := func(tmpdir, cmd string) core.Verdict {
		return p.m.Decide(core.Action{Kind: core.Command, Command: cmd, Cwd: p.root,
			Env: []string{"TMPDIR=" + tmpdir, "PATH=" + os.Getenv("PATH")}}).Verdict
	}
	if got := decide(own+"/", `rm -rf "$TMPDIR/x"`); got != core.Allow {
		t.Errorf("inside TMPDIR: got %s", got)
	}
	if got := decide(filepath.Dir(p.home), `rm -rf `+filepath.ToSlash(own)); got != core.Ask {
		t.Errorf("TMPDIR over the home folder: got %s", got)
	}
}

func TestLinksAreFollowed(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	link := func(to, at string) {
		if err := os.Symlink(to, at); err != nil {
			t.Skip(err)
		}
	}
	link(p.root, filepath.Join(p.tmp, "app"))
	link(filepath.Join(p.tmp, "work"), filepath.Join(p.root, "dist"))
	p.expect(core.Ask,
		`rm -rf `+p.slashTmp()+`/app/notes`,
		`rm -rf `+p.slashTmp()+`/app/`,
		`rm -rf `+p.slashTmp()+`/app/../app/notes`,
		`find `+p.slashTmp()+`/app -delete`,
	)
	// rm takes the link alone.
	p.expect(core.Allow, `rm -rf `+p.slashTmp()+`/app`, `rm -rf dist/a.txt`)
}

func TestWhatABuildMakesAgainIsDeletedWithoutAQuestion(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/node_modules/a/index.js", "x")
	p.write("home/app/web/dist/app.js", "x")
	p.write("home/app/web/cache.pyc", "x")
	p.write("home/app/build/out.js", "x") // not ignored
	p.expect(core.Allow,
		`rm -rf node_modules`,
		`rm -rf node_modules/a`,
		`rm -rf node_modules/*`,
		`rm -rf web/dist`,
		`rm -rf web`,
		`rm -rf NODE_MODULES_GONE`,
		`cd web && rm -rf dist && ls`,
	)
	p.says(`rm -rf build`, "1 file that git does not have")
	p.write("home/app/web/notes.md", "x")
	p.says(`rm -rf web`, "deletes web for good: 1 file that git does not have")
}

func TestTheProjectAndWhatIsOutsideAskFirst(t *testing.T) {
	p := newPlace(t)
	p.write("home/other/a", "x")
	p.write("home/app/sub/new", "x")
	p.git("init", "-q", "sub")
	p.says(`rm -rf ~/other`, "deletes ~/other for good: it is outside the project")
	p.says(`rm -rf ../other`, "it is outside the project")
	p.says(`rm -rf .git`, "it holds the history of the project")
	p.says(`rm -rf .git/hooks`, "it holds the history of the project")
	p.says(`rm -rf "$PWD"`, "deletes ~/app for good: it holds the whole project")
	p.says(`rm -rf ~`, "it holds the whole project")
	p.expect(core.Ask, `rm -rf /`, `rm -rf /*`)
	p.says(`rm -rf sub`, "it is a git repository of its own")
	// The outer repository says nothing of files in this one.
	p.says(`rm -rf sub/new`, "1 file that git does not have")
	p.expect(core.Allow, `rm -rf ~/gone`, `rm -rf ../gone`)
}

// Git Bash writes C:\Users as /c/Users, and has a /tmp of its own.
func TestPathsOfGitBash(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows has them")
	}
	p := newPlace(t)
	p.m.temps = []string{"/tmp"}
	p.write("home/app/notes/a.md", "x")
	p.write("home/other/a", "x")
	bash := func(path string) string {
		path = filepath.ToSlash(path)
		return "/" + strings.ToLower(path[:1]) + path[2:]
	}
	decide := func(cmd string) core.Decision {
		return p.m.Decide(core.Action{Kind: core.Command, Command: cmd, Cwd: p.root, Env: []string{"TEMP=" + p.tmp, "PATH=" + os.Getenv("PATH")}})
	}
	for cmd, want := range map[string]core.Verdict{
		`rm -rf ` + bash(p.root) + `/notes`:              core.Ask,
		`rm -rf ` + bash(p.home) + `/other`:              core.Ask,
		`cd ` + bash(p.home) + ` && rm -rf other`:        core.Ask,
		`rm -rf ` + bash(p.root) + `/gone`:               core.Allow,
		`rm -rf /tmp/work`:                               core.Allow,
		`cd /tmp && rm -rf work`:                         core.Allow,
		`rm -rf /tmp`:                                    core.Ask,
		`rm -rf /usr/share/doc`:                          core.Ask,
		`d=$(mktemp -d); rm -rf "$d"`:                    core.Allow,
		`cd "$(mktemp -d)" && mkdir x && rm -rf x && ls`: core.Allow,
	} {
		if d := decide(cmd); d.Verdict != want {
			t.Errorf("%s: got %s, want %s: %s", cmd, d.Verdict, want, d.Reason)
		}
	}
}

func TestWithoutGitNothingBringsFilesBack(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	if err := os.RemoveAll(filepath.Join(p.root, ".git")); err != nil {
		t.Fatal(err)
	}
	p.says(`rm -rf notes`, "the project is not in git")
}

func TestWhenGitFailsTheAnswerIsAQuestion(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	p.write("home/app/.git/HEAD", "broken")
	p.says(`rm -rf notes`, "git did not tell")
}

func TestAnAllowOpensADeletion(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	p.write("home/app/data/local.db", "x")
	p.m.allow = []shell.Pattern{pattern(t, "rm -rf data")}
	p.expect(core.Allow, `rm -rf data`)
	p.expect(core.Ask, `rm -rf notes`)
}

func TestABanGoesBeforeTheQuestion(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	p.m.deny = rules(t, config.UserSource, "rm -rf", "git push")
	p.expect(core.Deny, `rm -rf notes`, `rm -rf gone`, `rm -r notes; git push`)
	p.expect(core.Ask, `rm -r notes`)
}

// A value from the environment may be a secret, and the question goes into the
// journal.
func TestTheQuestionNamesVariablesAndNotTheirValues(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/hunter22/a", "x")
	d := p.m.Decide(core.Action{Kind: core.Command, Command: `rm -rf "$TOKEN"`, Cwd: p.root, Env: []string{"TOKEN=hunter22", "PATH=" + os.Getenv("PATH")}})
	if d.Verdict != core.Ask || strings.Contains(d.Reason, "hunter22") || !strings.Contains(d.Reason, "$TOKEN") {
		t.Errorf("got %s %q", d.Verdict, d.Reason)
	}
}

func TestTheListIsOffUnlessTurnedOn(t *testing.T) {
	p := newPlace(t)
	p.write("home/app/notes/a.md", "x")
	p.m = New(p.home, rules(t, config.UserSource, "git push"), nil, nil)
	p.expect(core.Allow, `rm -rf notes`)
}
