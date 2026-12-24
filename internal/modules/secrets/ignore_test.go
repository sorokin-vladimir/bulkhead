package secrets

import "testing"

// Keeping a secret out of git takes its name, not its content.
func TestProtectedNamesGoIntoIgnoreLists(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`echo .env > .gitignore`,
		`echo ".env" >> .gitignore`,
		`printf '%s\n' .env node_modules >> .dockerignore`,
		`echo "secrets/prod" >> src/.npmignore`,
		`echo .env >> .git/info/exclude`,
		`cd src && echo .env >> ../.gitignore`,
		`grep -qxF .env .gitignore || echo .env >> .gitignore`,
		`grep -q '.env' .gitignore .dockerignore`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
	for _, cmd := range []string{
		`echo .env | xargs cat`,
		`cat $(echo .env)`,
		`echo .env > list; xargs cat < list`,
		`echo .env > .gitignore > list`,
		`echo $API_TOKEN >> .gitignore`,
		`cat .env >> .gitignore`,
		`bash -c "echo .env | xargs cat" >> .gitignore`,
		`echo x > .env`,
		`grep -f .env .gitignore`,
		`grep -qf .env .gitignore`,
		`grep --file=.env .gitignore`,
		`grep -A 3 .env .gitignore`,
		`grep KEY .env .gitignore`,
		`grep .env .env`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should be denied: %s", cmd)
		}
	}
}
