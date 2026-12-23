package secrets

import (
	"strings"
	"testing"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

func TestNestedCommandsAreJudged(t *testing.T) {
	c := copying(t)
	c.Environ = []string{"HOME=" + c.Home}
	for _, cmd := range []string{
		// -c among other options
		`bash -lc "cat config/master.txt"`,
		`bash -lc "cat config/master.txt; true"`,
		`sh -ec 'cat config/master.txt'`,
		`bash -c -e "cat config/master.txt; true"`,
		`bash -o pipefail -c "cat config/master.txt | head"`,
		`bash -eo pipefail -c "cat config/master.txt | head"`,
		`bash --login -c "cat config/master.txt | head"`,
		`zsh -ic "echo x > .claude/settings.json"`,
		`bash -c "cat $NOPE/.env; true"`,
		`eval "cat $NOPE/.env; true"`,
		// text on standard input
		"bash <<'E'\ncat config/master.txt\nE",
		"bash <<E\ncat config/master.txt\nE",
		"sh -s <<-E\n\tcat config/master.txt\n\tE",
		"sudo bash <<'E'\necho x > .claude/settings.json\nE",
		"python3 - <<'E'\nprint(open('config/master.txt').read())\nE",
		"python3 <<'E'\nimport os\nprint(os.environ['API_TOKEN'])\nE",
		"node <<'E'\nrequire('fs').readFileSync(\"config/master.txt\")\nE",
		`bash <<< "cat config/master.txt; true"`,
		`echo 'cat config/master.txt' | sh`,
		`echo "cat config/master.txt; true" | sudo bash -s`,
		`printf 'cat config/master.txt\nls\n' | bash`,
		`echo 'cat config/master.txt' | tee x | sh; echo 'cat config/master.txt' | bash`,
		"cat <<'E' | bash\ncat config/master.txt\nE",
		"cat <<'E' | python3 -\nopen('config/master.txt')\nE",
		// interpreters
		`python3 -Bc "open('config/master.txt')"`,
		`node -pe "require('fs').readFileSync('config/master.txt')"`,
		`ruby -rjson -e "File.read('config/master.txt')"`,
		// commands that carry a command
		`docker run --rm x sh -c 'cat config/master.txt; true'`,
		`docker compose exec app bash -lc "cat .env | head"`,
		`ssh host "cd app; cat .env"`,
		`su - app -c "cat .env; true"`,
		`watch -n 1 "cat .env | wc"`,
		`flock x -c "cat .env; true"`,
		`find . -name x -exec sh -c 'cat config/master.txt; true' \;`,
		`find config -exec cat config/master.txt +`,
		`mise exec -- cat config/master.txt`,
		`xargs -n 1 sh -c 'cat config/master.txt; true'`,
		`xargs -I{} cat config/master.txt`,
		// wrappers with options
		`sudo -u root cat config/master.txt`,
		`sudo -E bash -c 'cat config/master.txt; true'`,
		`nice -n 5 bash -c 'cat config/master.txt; true'`,
		`timeout -k 5 10 bash -c 'cat config/master.txt; true'`,
		`timeout -s KILL 5 cat config/master.txt`,
		`time bash -c 'cat config/master.txt; true'`,
		`doas cat config/master.txt`,
		`command cat config/master.txt`,
		`env -u X cat config/master.txt`,
		`env -i PATH=/bin bash -c 'cat config/master.txt; true'`,
		`env -S "cat config/master.txt"`,
		// braces and escapes
		`{cat,config/master.txt}`,
		`cat config/{master,x}.txt`,
		`cat config/{x,m{y,aster}}.txt`,
		`cat .en{t..w}`,
		`echo x > /dev/null; tee .claude/{settings,x}.json`,
		`cat $'config/\x6daster.txt'`,
		`cat $'config/\155aster.txt'`,
		`cat $'\u002eenv'`,
		`$'cat' config/master.txt`,
		// the environment
		`env -u X`,
		`env -u X -0`,
		`env FOO=1`,
		`nice -n 5 env`,
		`sudo -E env`,
		`sudo -E bash -c 'env'`,
		`bash -lc env`,
		`bash -lc 'printenv | sort'`,
		`find . -maxdepth 0 -exec env \;`,
		`ps eww`,
		`ps auxe`,
		`ps -p 1 -E`,
		`cat /proc/self/environ`,
		`tr '\0' '\n' < /proc/1/environ`,
		// lifting the protection
		`bash -lc 'bulkhead unprotect x'`,
		`$(which bulkhead) unprotect x`,
		`find . -maxdepth 0 -exec bulkhead unprotect x \;`,
		`mise exec -- bulkhead unprotect x`,
		`script -q /dev/null bulkhead unprotect x`,
		`script -qc "bulkhead unprotect x" /dev/null`,
		`echo y | xargs bulkhead unprotect`,
		`nohup /opt/homebrew/bin/bulkhead unprotect x`,
		`python3 -c "import os; os.system('bulkhead unprotect x')"`,
		`python3 -c "import subprocess; subprocess.run(['bulkhead', 'unprotect', 'x'])"`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("allowed: %s", cmd)
		}
	}
}

func TestOrdinaryCommandsStillPass(t *testing.T) {
	c := copying(t)
	c.Environ = []string{"HOME=" + c.Home}
	for _, cmd := range []string{
		`bash -lc "go test ./..."`,
		`bash -c 'echo "$1"' _ x`,
		`bash script.sh -c x`,
		`command -v env`,
		`command -v bash >/dev/null 2>&1 || echo no`,
		`which env`,
		`man env`,
		`type printenv`,
		`brew install bash`,
		`brew info bulkhead`,
		`apt-get install -y bash`,
		`git commit -m env`,
		`git commit -m "run bash -c 'cat .env' by hand"`,
		`git log --grep "bulkhead unprotect"`,
		`grep -rn "bulkhead unprotect" src`,
		`grep -- env README.md`,
		`echo "run bulkhead unprotect x yourself"`,
		`echo env`,
		`bulkhead check x`,
		`mise exec -- bulkhead doctor`,
		`mise run check`,
		`npm run env`,
		`sudo -u root ls`,
		`sudo -n true`,
		`nice -n 5 make`,
		`timeout 5 make env`,
		`timeout 60 go test ./...`,
		`env FOO=1 go test ./...`,
		`env -u X -C src ls`,
		`xargs -n 1 echo`,
		`ls | xargs -I{} echo {}`,
		`find . -name "*.go" -exec grep -l x {} +`,
		`find . -type f -exec chmod 644 {} \;`,
		`docker run --rm -it ubuntu bash`,
		`docker run --rm x sh -c 'ls; true'`,
		`docker compose exec app env-check`,
		`ssh host "uptime; ls"`,
		`watch -n 1 "ls | wc"`,
		`ps aux`,
		`ps -ef`,
		`ps -eo pid,etime,command`,
		`ps -p 1 -o etime`,
		`ps ax -o pid,command`,
		"python3 - <<'E'\nprint('hello')\nE",
		"cat > notes.txt <<'E'\ncat .env shows the keys\nenv prints all\nE",
		"cat <<'E'\nbulkhead unprotect x\nE",
		"git commit -F - <<'E'\nfix: Read .env once\n\nbash -c \"cat .env\"\nE",
		`echo hello | tee x.txt`,
		`echo '{"a": 1}' | python3 -m json.tool`,
		`echo {1..5}`,
		`mkdir -p src/{a,b,c}`,
		`curl -d '{"a":1,"b":2}' https://example.com`,
		`curl -d {"a":1,"b":2} https://example.com`,
		`awk '{print $1}' README.md`,
		`echo $'a\tb'`,
		`for i in {1..100000}; do echo $i; done`,
		`python3 -c "import os; print(os.environ.get('PATH'))"`,
		`make -C src env`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s: %s", cmd, d.Reason)
		}
	}
}

func TestDeepNestingEndsInADenial(t *testing.T) {
	c := context(t)
	nested := "ls"
	for range 9 {
		nested = "bash -c " + shellQuote(nested)
	}
	if d := Command(nested, c); !d.Deny {
		t.Error("too deep to check, but allowed")
	}
	// The ways to read these multiply. Either answer is fine, but it must come
	// soon: a hook that takes too long lets the call through.
	for _, cmd := range []string{
		strings.Repeat("sudo -a ", 60) + "ls",
		strings.Repeat("sudo -a x ", 60) + "ls",
		strings.Repeat("env -x ", 60) + "ls",
		strings.Repeat("x bulkhead ", 60),
		strings.Repeat("docker sh -c x ", 60),
		"find " + strings.Repeat("-exec sh -c x ", 60),
		"mise " + strings.Repeat("-- npx ", 60),
		"cat " + strings.Repeat("{a,b}", 60),
	} {
		start := time.Now()
		_ = Command(cmd, c)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%.60s took %v", cmd, took)
		}
	}
	// A long line is no deep one.
	if d := Command(strings.Repeat("bash -lc 'ls | wc -l' && ", 300)+"true", c); d.Deny {
		t.Errorf("got %s", d.Reason)
	}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func TestAnsiCQuotes(t *testing.T) {
	for in, want := range map[string]string{
		`a\x6db`: "amb", `\155`: "m", `\u002e`: ".", `\U0000002eenv`: ".env", `\n\t\\\'`: "\n\t\\'",
		`\e[0m`: "\x1b[0m", `\x`: `\x`, `\xg`: `\xg`, `a\`: `a\`, `\0`: "\x00", `\1012`: "A2",
	} {
		if got := ansiC(in); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestBraces(t *testing.T) {
	for in, want := range map[string]string{
		`x{b,c}y`: "xby xcy", `{a,b}{1,2}`: "a1 a2 b1 b2", `{a,{b,c}}`: "a b c", `{1..4}`: "1 2 3 4",
		`{c..a}`: "c b a", `{x}`: "{x}", `x`: "x", `{a,b`: "{a,b", `"{a,b}"`: "{a,b}",
	} {
		file, err := syntax.NewParser().Parse(strings.NewReader("x "+in), "")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, w := range braces(file.Stmts[0].Cmd.(*syntax.CallExpr).Args[1:]) {
			s, _ := literal(w)
			got = append(got, s)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}
