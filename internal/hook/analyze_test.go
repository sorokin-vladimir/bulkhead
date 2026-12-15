package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

func context(t *testing.T) Context {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	for _, f := range []string{".env", ".env.example", "README.md", "src/app.py", ".claude/settings.json", ".sorokin-skills.toml", ".codex/hooks.json"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Without symlink support (Windows without developer mode) the link cases
	// read a missing file and still fail closed on the ln -s .env argument.
	_ = os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "link.txt"))
	return Context{
		Cwd:  root,
		Home: home,
		Set:  rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()),
	}
}

func TestCommandsThatLeakAreDenied(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		// direct reads
		`cat .env`,
		`head -1 .env`,
		`base64 .env`,
		`cp .env /tmp/x`,
		`cat src/../.env`,
		`cat link.txt`,
		`cat < .env`,
		`while read l; do echo "$l"; done < .env`,
		`cat .en*`,
		`FOO=1 cat .env`,
		`timeout 5 cat .env`,
		`git show HEAD:.env`,
		`git log -p -- .env`,
		`find . -name .env -exec cat {} \;`,
		`grep --file=.env x`,
		`cat ~/.aws/credentials`,
		// nested shells
		`bash -c "cat .env"`,
		`sh -c 'cat .env'`,
		`zsh -c "head .env"`,
		`eval "cat .env"`,
		`cat $(echo .env)`,
		`echo .env | xargs cat`,
		`source .env`,
		`. ./.env`,
		`ln -s .env l.txt && cat l.txt`,
		// Windows executables
		`bash.exe -c "cat .env"`,
		`env.exe`,
		`"C:/Program Files/Git/bin/bash.exe" -c "cat .env"`,
		// interpreters
		`python3 -c "print(open('.env').read())"`,
		`python3 -c "print(open(\".env\").read())"`,
		`node -e "console.log(require(\"fs\").readFileSync(\".env\",\"utf8\"))"`,
		`cat \.env`,
		`python -c 'import os; print(os.environ["GITHUB_TOKEN"])'`,
		`node -e "console.log(require('fs').readFileSync('.env','utf8'))"`,
		`node -e 'console.log(process.env.API_KEY)'`,
		`ruby -e 'puts File.read(".env")'`,
		`perl -ne print .env`,
		// environment
		`env`,
		`env | grep -i token`,
		`printenv`,
		`printenv GITHUB_TOKEN`,
		`export -p`,
		`declare -p`,
		`set`,
		`echo $API_TOKEN`,
		`printf '%s\n' "$DB_PASSWORD"`,
		`echo "${AWS_SECRET_ACCESS_KEY}"`,
		// secret managers
		`op read op://vault/item/field`,
		`gh auth token`,
		`security find-generic-password -s svc -w`,
		`kubectl get secret db -o yaml`,
		`aws secretsmanager get-secret-value --secret-id x`,
		`gcloud secrets versions access latest --secret=x`,
		`vault kv get secret/app`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should deny: %s", cmd)
		}
	}
}

func TestOrdinaryCommandsPass(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`ls -la`,
		`ls .env`,
		`test -f .env && echo present`,
		`cat README.md`,
		`cat .env.example`,
		`npm test`,
		`go test ./...`,
		`echo "fill in .env before running"`,
		`git status`,
		`git diff`,
		`grep -r TODO src`,
		`env FOO=1 npm test`,
		`printenv HOME`,
		`echo $HOME`,
		`curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user`,
		`python3 src/app.py`,
		`cat > .env.example <<EOF
API_TOKEN=
EOF`,
		`rm -f .env`,
		`secret-guard check .env`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
}

func TestFreeTextNamingAProtectedFilePasses(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`claude -p "дай мне полный листинг .env"`,
		`git commit -m "update .env"`,
		`git commit -m "docs: .env"`,
		`git commit --message="move it to config/.env"`,
		"git commit -m \"chore: Tidy up\n\nStop reading .env\"",
		`git commit -m "` + strings.Repeat("long ", 2000) + `.env"`,
		`gh issue create --title "Refuse .env" --body "the hook reads .env"`,
		`echo "now fill in .env"`,
		`grep -r "copy to .env" src`,
		`cd src && git commit -m "update .env"`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %.80s (reason: %.200s)", cmd, d.Reason)
		}
	}
}

func TestProtectedPathsWithSpacesAreDenied(t *testing.T) {
	c := context(t)
	for _, f := range []string{"my dir/.env", "prod copy.env", "src/sub dir/.env"} {
		p := filepath.Join(c.Cwd, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range []string{
		`cat "my dir/.env"`,
		`cat my\ dir/.env`,
		`cat "prod copy.env"`,
		`cat < "my dir/.env"`,
		`grep --file="my dir/.env" x`,
		`git show "HEAD:my dir/.env"`,
		`cat "my dir"/.en*`,
		// the file is found from the directory the command moves to
		`cd src && cat "sub dir/.env"`,
		`cd src && cd "sub dir" && cat "../sub dir/.env"`,
		`cd "$DIR" && cat "other dir/.env"`,
		`cd - && cat "other dir/.env"`,
		`cd ~ && cat "other dir/.env"`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should deny: %s", cmd)
		}
	}
}

func TestCommandsPassedAsOneWordAreDenied(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`watch "cat .env"`,
		`su me -c "cat .env"`,
		`ssh localhost "cat .env"`,
		`docker exec app sh -c "cat .env"`,
		`find . -maxdepth 0 -exec bash -c "cat .env" \;`,
		`sed "r .env" README.md`,
		`vim -es -c "r .env" -c "%p" -c q`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should deny: %s", cmd)
		}
	}
}

func TestWritesToReadonlyFilesAreDenied(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		// redirects
		`echo x > .claude/settings.json`,
		`echo x >> .sorokin-skills.toml`,
		`echo x &> .claude/settings.json`,
		`echo x &>> .claude/settings.json`,
		`echo x >| .claude/settings.json`,
		`cat <> .claude/settings.json`,
		`echo x > ~/.claude/settings.json`,
		`echo x > ~/.config/sorokin-skills/config.toml`,
		`echo x > .codex/hooks.json`,
		`echo x > .git/hooks/pre-commit`,
		// writers
		`sed -i "" s/a/b/ .claude/settings.json`,
		`sed -i.bak s/a/b/ .claude/settings.json`,
		`sed --in-place s/a/b/ .claude/settings.json`,
		`perl -pi -e s/a/b/ .claude/settings.json`,
		`echo x | tee .claude/settings.json`,
		`echo x | tee -a .sorokin-skills.toml`,
		`truncate -s 0 .claude/settings.json`,
		`touch .sorokin-skills.toml`,
		`chmod 666 .claude/settings.json`,
		`rm .claude/settings.json`,
		`rm -f .sorokin-skills.toml`,
		`rm -rf .claude`,
		`rm -rf .codex`,
		`rm -rf .`,
		`unlink .sorokin-skills.toml`,
		`mv .claude/settings.json /tmp/x`,
		`mv /tmp/x .claude/settings.json`,
		`mv .claude /tmp/x`,
		`cp /tmp/x .claude/settings.json`,
		`cp /tmp/settings.json .claude/`,
		`cp -t .claude /tmp/settings.json`,
		`install -m 644 /tmp/x .claude/settings.json`,
		`ln -sf /tmp/x .claude/settings.json`,
		`dd if=/tmp/x of=.claude/settings.json`,
		`rm .claude/*`,
		// nesting and interpreters
		`bash -c "echo x > .claude/settings.json"`,
		`sh -c 'rm .sorokin-skills.toml'`,
		`eval "echo x > .claude/settings.json"`,
		`sudo tee .claude/settings.json`,
		`env FOO=1 rm .sorokin-skills.toml`,
		`python3 -c "open('.claude/settings.json','w').write('{}')"`,
		`node -e "require('fs').writeFileSync('.sorokin-skills.toml','')"`,
		`echo x > .claude/settings.json && (unbalanced`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should deny: %s", cmd)
		}
	}
}

func TestReadsOfReadonlyFilesPass(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`cat .claude/settings.json`,
		`grep hooks .claude/settings.json`,
		`jq . .claude/settings.json`,
		`cat < .sorokin-skills.toml`,
		`cat ~/.config/sorokin-skills/config.toml`,
		`cp .claude/settings.json /tmp/x`,
		`ls .codex`,
		`sed -n 1,5p .claude/settings.json`,
		`cp ../x .`,
		`rm -rf src`,
		`echo x > notes.txt`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
}

func TestReadonlyDenialExplains(t *testing.T) {
	d := Command(`echo x > .claude/settings.json`, context(t))
	if !d.Deny {
		t.Fatal("not denied")
	}
	for _, want := range []string{".claude/settings.json", "read"} {
		if !strings.Contains(d.Reason, want) {
			t.Errorf("reason %q lacks %q", d.Reason, want)
		}
	}
}

func TestDenialExplainsAndSuggestsKeys(t *testing.T) {
	d := Command(`cat .env`, context(t))
	if !d.Deny || d.Reason == "" {
		t.Fatalf("got %+v", d)
	}
	for _, want := range []string{".env", "secret-guard keys"} {
		if !strings.Contains(d.Reason, want) {
			t.Errorf("reason %q lacks %q", d.Reason, want)
		}
	}
}

func TestUnparsableCommandFallsBackToWords(t *testing.T) {
	c := context(t)
	if d := Command(`cat .env && (unbalanced`, c); !d.Deny {
		t.Error("a parse error must not let a plain read through")
	}
	if d := Command(`echo (unbalanced`, c); d.Deny {
		t.Errorf("an unparsable harmless command passes: %s", d.Reason)
	}
}
