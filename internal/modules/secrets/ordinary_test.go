package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

func TestWorthMasking(t *testing.T) {
	for v, want := range map[string]bool{
		"password":                  false,
		"development":               false,
		"localhost":                 false,
		"changeme":                  false,
		"postgres":                  false,
		"abc12":                     false, // too short
		"hunter2":                   true,
		"Tr0ub4dor":                 true,
		"tok-7f3a9c11":              true,
		"dGVzdA==":                  true,
		"correcthorsebatterystaple": true,
		"пароль-1":                  true,
	} {
		if got := worthMasking(v); got != want {
			t.Errorf("%q: got %v, want %v", v, got, want)
		}
	}
}

func TestMaskedValueStandsAlone(t *testing.T) {
	for _, tc := range []struct{ text, value, want string }{
		{"x=hunter2 y", "hunter2", "x=[R] y"},
		{"hunter2s", "hunter2", "hunter2s"},
		{"ahunter2", "hunter2", "ahunter2"},
		{"postgres://app:hunter2@db", "hunter2", "postgres://app:[R]@db"},
		{`{"k":"hunter2"}`, "hunter2", `{"k":"[R]"}`},
		{"hunter2hunter2 hunter2", "hunter2", "hunter2hunter2 [R]"},
		{"dGVzdA==abc", "dGVzdA==", "[R]abc"},
		{"xdGVzdA==", "dGVzdA==", "xdGVzdA=="},
		{"-key-abc", "-key-", "[R]abc"},
		{"hunter2", "hunter2", "[R]"},
	} {
		got, changed := Mask(tc.text, []Secret{{Kind: keys.KeyName, Name: "K", Value: tc.value}})
		got = strings.ReplaceAll(got, "[REDACTED:KEY:K]", "[R]")
		if got != tc.want || changed != (got != tc.text) {
			t.Errorf("%q in %q: got %q %v, want %q", tc.value, tc.text, got, changed, tc.want)
		}
	}
}

// The last character of an escape sequence is a letter or digit, but not a
// part of the word after it.
func TestValueRightAfterAnEscapeIsMasked(t *testing.T) {
	token := "ghp_" + fill(36)
	secrets := []Secret{{Kind: keys.KeyName, Name: "K", Value: "hunter2"}}
	for _, before := range []string{
		"\x1b[31m", "\x1b[0;1;38;5;196m", "\x1b[2K", // terminal codes
		`\x1b[31m`, `\u001b[31m`, `\u001B[1m`, `\033[31m`, `\e[31m`, // the same, spelled out
		`\n`, `\t`, `\r`, `line\n`, // inside JSON
		`\u0026`, `\u003d`, `\x3d`,
		"password%3D", "%3a", // inside a URL
	} {
		if got, _ := Mask("a "+before+"hunter2 b", secrets); got != "a "+before+"[REDACTED:KEY:K] b" {
			t.Errorf("%q: got %q", before, got)
		}
		if got, _ := Mask("a "+before+token+" b", nil); got != "a "+before+"[REDACTED:FORMAT:github-token] b" {
			t.Errorf("%q before a token: got %q", before, got)
		}
	}
	for _, text := range []string{"31mhunter2", "[31mhunter2", "nhunter2", "3Dhunter2", "u0026hunter2", "100% ahunter2", `\nahunter2`} {
		if got, changed := Mask(text, secrets); changed {
			t.Errorf("%q changed to %q", text, got)
		}
	}
}

// The cases that opened the issue: placeholder values garbled ordinary text.
func TestOrdinaryWordsInProtectedFilesStayReadable(t *testing.T) {
	root := t.TempDir()
	env := "POSTGRES_PASSWORD=password\nDATABASE_URL=postgres://app:password@db/app\nNODE_ENV=development\nAPI_TOKEN=tok-7f3a9c11\n"
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	set := rules.New(root, t.TempDir(), rules.DefaultProtect(), rules.DefaultAllow())
	secrets, err := Secrets(set, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := "5 wrong passwords in a row; set NODE_ENV to development; token tok-7f3a9c11"
	got, _ := Mask(text, secrets)
	want := "5 wrong passwords in a row; set NODE_ENV to development; token [REDACTED:KEY:API_TOKEN]"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
