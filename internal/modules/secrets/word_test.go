package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func assertDenied(t *testing.T, c Context, cmds ...string) {
	t.Helper()
	for _, cmd := range cmds {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should deny: %s", cmd)
		}
	}
}

func assertAllowed(t *testing.T, c Context, cmds ...string) {
	t.Helper()
	for _, cmd := range cmds {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
}

// folder makes dir with one file in it below the project of c.
func folder(t *testing.T, c Context, dir string) {
	t.Helper()
	full := filepath.Join(c.Cwd, dir)
	if err := os.MkdirAll(full, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "db.yml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWordLikeAProtectedFolderPassesWithoutTheFolder(t *testing.T) {
	c := context(t)
	assertAllowed(t, c,
		`gcloud secrets list`,
		`npm run secrets`,
		`grep -rn secrets src`,
		`python3 -c "print({'secrets': 1})"`,
	)
	assertDenied(t, c,
		`cat secrets/db.yml`,
		`tar c ./secrets`,
		`cat .env`,
		// History may hold a folder that is gone from the disk.
		`git log -p -- secrets`,
		`cd "$(cat dir.txt)" && tar c secrets`,
	)
}

func TestProtectedFolderIsDeniedByItsBareName(t *testing.T) {
	c := context(t)
	folder(t, c, "secrets")
	assertDenied(t, c,
		`grep -r x secrets`,
		`tar c secrets`,
		`cp -r secrets /tmp/x`,
		`cd src && cd .. && tar c secrets`,
		`python3 -c "import shutil; shutil.copytree('secrets', '/tmp/x')"`,
	)
}

func TestSubcommandNamedLikeAnExistingFolderPasses(t *testing.T) {
	c := context(t)
	folder(t, c, "secrets")
	assertAllowed(t, c,
		`gcloud secrets list`,
		`gcloud --project p secrets list`,
		`supabase secrets list`,
		`fly secrets list`,
	)
	assertDenied(t, c,
		`gcloud builds submit secrets`,
		`gcloud secrets create x --data-file=secrets/db.yml`,
		`gcloud secrets create x --data-file secrets/db.yml`,
		`gcloud secrets versions access latest --secret=x`,
	)
}
