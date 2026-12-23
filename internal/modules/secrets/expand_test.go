package secrets

import (
	"strings"
	"testing"
)

func withEnv(t *testing.T) Context {
	t.Helper()
	c := context(t)
	c.Set = c.Set.With([]string{"config/master.txt"}, nil, "project").WithReadonly([]string{"~/.config/tool.yml"}, "user")
	c.Environ = []string{"HOME=" + c.Home, "PROJ=" + c.Cwd, "CONF=config/master.txt", "EMPTY=",
		"MY_TOKEN=tok-Secret-123", "CERT=/etc/ssl/ca.pem", "PLAIN=README.md"}
	return c
}

func TestVariablesInPathsAreResolved(t *testing.T) {
	c := withEnv(t)
	for _, cmd := range []string{
		// home
		`cat $HOME/.aws/credentials`,
		`cat "$HOME/.aws/credentials"`,
		`cat ${HOME}/.aws/credentials`,
		`cat "${HOME}"/.aws/credentials`,
		`cat < $HOME/.aws/credentials`,
		`grep --file=$HOME/.aws/credentials x`,
		`bash -c "cat $HOME/.aws/credentials"`,
		`bash -c 'cat $HOME/.aws/credentials'`,
		`python3 -c "print(open('$HOME/.aws/credentials').read())"`,
		`echo allow > $HOME/.config/bulkhead/config.toml`,
		`cp x "${HOME}/.config/bulkhead/config.toml"`,
		`tee $HOME/.config/tool.yml`,
		// the environment and the working directory
		`cat $CONF`,
		`cat "$PROJ/config/master.txt"`,
		`cat $PWD/config/master.txt`,
		`cat ${NOPE:-config/master.txt}`,
		`cat ${NOPE-$CONF}`,
		// set on the line
		`f=.env; cat $f`,
		`f=.env && cat "$f"`,
		`d=config; cat $d/master.txt`,
		`d=config; f=$d/master.txt; cat $f`,
		`export F=.env; cat $F`,
		`local f=.env; cat $f`,
		`f=README.md; if true; then f=.env; else f=x; fi; cat $f`,
		`f=.e; f+=nv; cat $f`,
		`a=(README.md .env); cat "${a[@]}"`,
		`for f in README.md .env; do cat "$f"; done`,
		`for f in config/*; do cat $PROJ/config/master.txt; done`,
		`f=.env bash -c 'cat $f'`,
		// the command itself
		`c=cat; $c .env`,
		`c="cat .env"; $c`,
		`$NOPE .env`,
		`$(which cat) .env`,
		`"$(brew --prefix)/bin/cat" .env`,
		`b=bulkhead; $b unprotect x`,
		`$(brew --prefix)/bin/bulkhead unprotect x`,
		// known as far as it matters
		`cat $NOPE/.env`,
		`cat "$(git rev-parse --show-toplevel)/.env"`,
		`cat secrets/$NOPE`,
		`cat < $(pwd)/.env`,
		`cat .e${NOPE}nv`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("allowed: %s", cmd)
		}
	}
}

func TestVariablesInHarmlessCommandsPass(t *testing.T) {
	c := withEnv(t)
	for _, cmd := range []string{
		`cat $PLAIN`,
		`cat $HOME/notes.txt`,
		`cat "$NOPE"`,
		`ls -la $HOME/.aws`,
		`test -f "$HOME/.aws/credentials" && echo yes`,
		`echo $CERT`,
		`echo "$HOME/.aws/credentials"`,
		`f=README.md; cat $f`,
		`for f in src/*.py; do wc -l "$f"; done`,
		`git commit -m "$NOPE"`,
		`git commit -m "$(cat README.md)"`,
		`$NOPE --version`,
		`cd "$HOME" && ls`,
		`cat "$1" "$@"`,
		`curl -H "Authorization: Bearer $MY_TOKEN" https://api.example.com`,
		`go build -o "$NOPE/bin/x" ./...`,
		`echo x > "$NOPE/out.txt"`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s: %s", cmd, d.Reason)
		}
	}
}

// The reason goes to the agent: it must not become a way to read a variable.
func TestDenialDoesNotShowTheEnvironment(t *testing.T) {
	c := withEnv(t)
	for cmd, want := range map[string]string{
		`cat "$MY_TOKEN/.env"`:               "$MY_TOKEN/.env",
		`f=$MY_TOKEN; cat $f/.env`:           "$MY_TOKEN/.env",
		`cat < /x/${MY_TOKEN}.key`:           "/x/$MY_TOKEN.key",
		`printenv $MY_TOKEN PASSWORD`:        "$MY_TOKEN",
		`bash -c "cat $MY_TOKEN/.env"`:       "$MY_TOKEN/.env",
		`cat "$NOPE/.env"`:                   ".../.env",
		`echo x > $MY_TOKEN/../.codex/a`:     "",
		`python3 -c "open('$MY_TOKEN.key')"`: "$MY_TOKEN.key",
	} {
		d := Command(cmd, c)
		if strings.Contains(d.Reason, "tok-Secret-123") || !strings.Contains(d.Reason, want) {
			t.Errorf("%s: got %q", cmd, d.Reason)
		}
	}
}

func TestManyValuesStayBounded(t *testing.T) {
	c := withEnv(t)
	line := "a=x0"
	for _, v := range "123456789" {
		line += "; a+=x" + string(v)
	}
	line += "; cat " + strings.Repeat("$a", 200) + "; cat .env"
	if d := Command(line, c); !d.Deny {
		t.Error("the rest of the line is still judged")
	}
	if got := c.expand(nil); len(got) != 1 {
		t.Errorf("got %q", got)
	}
}
