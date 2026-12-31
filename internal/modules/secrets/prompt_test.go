package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// A refused message has no way around it, so an ordinary value that happens to
// stand in a secrets file must not hold one back.
func TestPromptLooksForSureSecretsOnly(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	for name, text := range map[string]string{
		".env": "APP_NAME=orders-service\nREGION=eu-west-1\nBASE_URL=https://example.com/api\n" +
			"NEXT_PUBLIC_API_KEY=pk-visible-1\n" +
			"API_TOKEN=tok-7f3a9c11\nTOKEN_GITHUB=gh-55aa66bb\nDATABASE_URL=postgres://app:word-Pass2@db/app\n",
		"notes.key": "the door code is qwx81kd02mzp4\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := New(rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), home)
	env := []string{"DEPLOY_PASSWORD=hunter2-prod", "HOSTNAME=laptop-17"}
	github := "ghp_" + fill(36)
	pem := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat(fill(64)+"\n", 3) + "-----END " + "PRIVATE KEY-----"
	for _, tc := range []struct {
		text string
		line int
		what string
	}{
		{"restart orders-service in eu-west-1, see https://example.com/api on laptop-17", 0, ""},
		{"pk-visible-1 is in the page anyway", 0, ""},
		{"password: letmein-now99", 0, ""},
		{"use tok-7f3a9c11", 1, "API_TOKEN from .env"},
		{"use gh-55aa66bb", 1, "TOKEN_GITHUB from .env"},
		{"a\nb\npsql with word-Pass2", 3, "DATABASE_URL from .env"},
		{"a\nhunter2-prod", 2, "the variable DEPLOY_PASSWORD"},
		{"try qwx81kd02mzp4", 1, "a value from notes.key"},
		{"a\r\n" + github, 2, "a text of the format github-token"},
		{"a\nb\n" + pem, 3, "a text of the format private-key"},
	} {
		got, err := m.Prompt(core.Action{Cwd: root, Env: env}, tc.text)
		if err != nil {
			t.Fatal(err)
		}
		if tc.line == 0 {
			if len(got) != 0 {
				t.Errorf("%q passes: got %+v", tc.text, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Line != tc.line || got[0].What != tc.what {
			t.Errorf("%q: got %+v, want line %d, %s", tc.text, got, tc.line, tc.what)
		}
	}
	if got, _ := m.IgnoreFormats([]string{"github-token"}).Prompt(core.Action{Cwd: root}, github); len(got) != 0 {
		t.Errorf("an ignored format: got %+v", got)
	}
	if got, _ := m.GuardOnly().Prompt(core.Action{Cwd: root}, "tok-7f3a9c11"); len(got) != 0 {
		t.Errorf("the module is off: got %+v", got)
	}
}
