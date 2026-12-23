package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

func maskProject(t *testing.T) (*rules.Set, string) {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	files := map[string]string{
		".env":            "API_TOKEN=tok-7f3a9c11\nDB_URL=postgres://app:hunter2pass@db/app\nDEBUG=true\nPORT=5432\nEMPTY=\n",
		".env.example":    "API_TOKEN=example-not-secret\n",
		"keys/deploy.pem": "-----BEGIN KEY-----\n",
	}
	for name, text := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), root
}

func TestSecretsComeFromProtectedFilesOnly(t *testing.T) {
	set, _ := maskProject(t)
	secrets, err := Secrets(set, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, s := range secrets {
		values = append(values, s.Value)
	}
	joined := strings.Join(values, "|")
	for _, want := range []string{"tok-7f3a9c11", "postgres://app:hunter2pass@db/app", "hunter2pass"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, skip := range []string{"example-not-secret", "true", "5432"} {
		for _, v := range values {
			if v == skip {
				t.Errorf("%q must not be masked: allowed file or too short to be a secret", skip)
			}
		}
	}
}

func TestMaskReplacesEveryOccurrence(t *testing.T) {
	set, _ := maskProject(t)
	secrets, _ := Secrets(set, false, nil)
	out, changed := Mask("token tok-7f3a9c11 again tok-7f3a9c11; db postgres://app:hunter2pass@db/app", secrets)
	if !changed || strings.Contains(out, "tok-7f3a9c11") || strings.Contains(out, "hunter2pass") {
		t.Fatalf("got %q", out)
	}
	if !strings.Contains(out, "[REDACTED:KEY:API_TOKEN]") || !strings.Contains(out, "[REDACTED:KEY:DB_URL]") {
		t.Errorf("got %q", out)
	}
}

func TestMaskCatchesAPasswordOutsideItsURL(t *testing.T) {
	set, _ := maskProject(t)
	secrets, _ := Secrets(set, false, nil)
	out, changed := Mask("connecting with password hunter2pass", secrets)
	if !changed || strings.Contains(out, "hunter2pass") {
		t.Errorf("got %q", out)
	}
}

func TestMaskLeavesCleanTextAlone(t *testing.T) {
	set, _ := maskProject(t)
	secrets, _ := Secrets(set, false, nil)
	if out, changed := Mask("PORT is 5432, DEBUG=true", secrets); changed || out != "PORT is 5432, DEBUG=true" {
		t.Errorf("got %q, %v", out, changed)
	}
}

func TestMaskWalksJSONValues(t *testing.T) {
	set, _ := maskProject(t)
	secrets, _ := Secrets(set, false, nil)
	in := map[string]any{
		"stdout":      "value: tok-7f3a9c11\n",
		"stderr":      "",
		"interrupted": false,
		"nested":      []any{"x", map[string]any{"y": "tok-7f3a9c11"}},
	}
	out, changed := MaskValue(in, secrets)
	if !changed {
		t.Fatal("want a change")
	}
	m := out.(map[string]any)
	if m["stdout"] != "value: [REDACTED:KEY:API_TOKEN]\n" || m["interrupted"] != false {
		t.Errorf("got %+v", m)
	}
	if strings.Contains(stringify(out), "tok-7f3a9c11") {
		t.Errorf("nested value leaked: %+v", out)
	}
}

func stringify(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var b strings.Builder
		for _, i := range x {
			b.WriteString(stringify(i))
		}
		return b.String()
	case map[string]any:
		var b strings.Builder
		for _, i := range x {
			b.WriteString(stringify(i))
		}
		return b.String()
	}
	return ""
}

func TestEnvSecretsTakeSecretNamesOnly(t *testing.T) {
	got := EnvSecrets([]string{"GITHUB_TOKEN=ghp_123456", "DB_PASSWORD=hunter22", "PATH=/usr/bin", "HOME=/home/u", "API_KEY=x", "MALFORMED"})
	names := map[string]string{}
	for _, s := range got {
		names[s.Name] = s.Value
	}
	if len(names) != 2 || names["GITHUB_TOKEN"] != "ghp_123456" || names["DB_PASSWORD"] != "hunter22" {
		t.Errorf("got %v", got)
	}
}
