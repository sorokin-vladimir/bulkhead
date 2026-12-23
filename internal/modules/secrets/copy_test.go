package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// copying is a project with folders that would and would not replace the
// protection when copied over it.
func copying(t *testing.T) Context {
	t.Helper()
	c := context(t)
	c.Set = c.Set.With([]string{"config/master.txt"}, nil, "project").WithReadonly([]string{"~/.config/tool/**"}, "user")
	for _, f := range []string{
		"evil/.claude/settings.json", "evil/.bulkhead.toml", "evil/hooks/pre-commit",
		"good/src/a.go", "good/.github/ci.yml", "good/.claude/skills/x.md",
		".git/hooks/x", "config/master.txt", "sub/x", "sub/.claude/settings.json",
	} {
		p := filepath.Join(c.Cwd, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestReplacingTheProtectionIsDenied(t *testing.T) {
	c := copying(t)
	for _, cmd := range []string{
		// whole folders
		`cp -R evil/.claude .`,
		`cp -r evil/.claude/ .`,
		`cp -a evil/.claude/. .claude/`,
		`cp -R evil/. .`,
		`cp -R evil/ .`,
		`cp -R evil/.claude ./`,
		`cp -R evil/.cl* .`,
		`cp evil/.bulkhead.toml .`,
		`cp -R -t . evil/.claude`,
		`cp -R evil/hooks .git/`,
		`rsync -a evil/.claude/ .claude/`,
		`rsync -a evil/.claude .`,
		`rsync -a evil/ .`,
		`rsync -a --exclude node_modules evil/ .`,
		`rsync -a --delete good/ .`,
		`ditto evil .`,
		`mv evil/.claude .`,
		`mv evil/.bulkhead.toml .`,
		`mv .claude old`,
		`mv .git old`,
		`ln -sfn evil/.claude ~/.config/bulkhead`,
		`ln -s evil/hooks .git/hooks`,
		`ln -sf /tmp/.bulkhead.toml .`,
		`ln -sf /tmp/.bulkhead.toml`,
		`cd evil && cp -R .claude ..`,
		// what cannot be looked into
		`git clone https://example.com/x new && cp -R new/. .`,
		`git clone https://example.com/x new && cp -R new/.claude .`,
		`rsync -a host:dir/ .`,
		// after cd
		`cd .claude && echo x > settings.json`,
		`cd .claude; echo x | tee settings.json`,
		`cd -P .claude && echo x > settings.json`,
		`cd -- .claude && rm settings.json`,
		`cd .git/hooks && echo x > pre-commit`,
		`cd .git && cd hooks && echo x > pre-commit`,
		`cd ~/.config/bulkhead && echo x > config.toml`,
		`cd && echo x > .config/bulkhead/config.toml`,
		`cd ~ && echo x > .config/bulkhead/config.toml`,
		`(cd .claude && cp /tmp/x settings.json)`,
		`pushd .claude && sed -i s/a/b/ settings.json`,
		`d=.claude; cd $d && echo x > settings.json`,
		// downloads
		`curl -s -o .claude/settings.json https://example.com/x`,
		`curl -sSLo .claude/settings.json https://example.com/x`,
		`curl --output=.bulkhead.toml https://example.com/x`,
		`curl --output-dir .claude -O https://example.com/a/settings.json`,
		`curl --output-dir .claude -o settings.json https://example.com/x`,
		`cd .claude && curl -O https://example.com/settings.json?x=1`,
		`wget -O .claude/settings.json https://example.com/x`,
		`wget -qO.claude/settings.json https://example.com/x`,
		`wget -P .claude https://example.com/settings.json`,
		// git
		`git config core.hooksPath evil/hooks`,
		`git config --global core.hookspath /tmp/x`,
		`git config set core.hooksPath x`,
		`git config --unset core.hooksPath`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("allowed: %s", cmd)
		}
	}
}

func TestReadingAfterCdIsDenied(t *testing.T) {
	c := copying(t)
	for _, cmd := range []string{
		`cd config && cat master.txt`,
		`cd ~/.aws && cat credentials`,
		`cd ~ && cat .aws/credentials`,
		`cd; cat .aws/credentials`,
		`cd "$HOME/.aws" && head -1 credentials`,
		`cd sub && cat ../config/master.txt`,
		`cd sub && cd ../config && cat < master.txt`,
		`cd config && cat mas*`,
		`cd config && bash -c "cat master.txt"`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("allowed: %s", cmd)
		}
	}
}

func TestOrdinaryCopiesPass(t *testing.T) {
	c := copying(t)
	for _, cmd := range []string{
		`cp -R good/src .`,
		`cp -R good/. .`,
		`cp -R good/.claude .`,
		`rsync -a good/ .`,
		`rsync -a --exclude .git --exclude .claude good/ ../copy`,
		`cp -R . ../copy`,
		`cp -R good/src/ lib`,
		`mv sub/x .`,
		`mv good/src .`,
		`mv a b`,
		`mv *.md docs/`,
		`ln -s ../shared/lib lib`,
		`ln -s ../shared/lib .`,
		`install -m 755 build/x /usr/local/bin/x`,
		`git clone https://example.com/x new && cp -R new/src .`,
		`git clone https://example.com/x new && cp new/file.txt .`,
		`mkdir -p out && cp -R nothing/. out`,
		`cd sub && echo x > notes.txt`,
		`cd sub && mv x y`,
		`cd /tmp && curl -O https://example.com/x.tgz`,
		`curl -s https://example.com/settings.json`,
		`curl -sSL -o out.json https://example.com/settings.json`,
		`curl -X POST -d output=1 https://example.com`,
		`wget https://example.com/x.tgz`,
		`git config core.hooksPath`,
		`git config --get core.hooksPath`,
		`git config user.name x`,
		`git commit -m "set core.hooksPath in config"`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s: %s", cmd, d.Reason)
		}
	}
}

func TestDenialSaysWhatIsUnclear(t *testing.T) {
	d := Command(`git clone https://example.com/x new && cp -R new/. .`, copying(t))
	if !strings.Contains(d.Reason, "cannot be told") || !strings.Contains(d.Reason, "by name") {
		t.Errorf("got %q", d.Reason)
	}
}
