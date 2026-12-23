package secrets

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// withHome is the module for an empty project and a home folder with files.
func withHome(t *testing.T, files map[string]string, protect, allow []string) (*Module, string) {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	for name, text := range files {
		p := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set := rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()).With(protect, allow, "user")
	return New(set, home), home
}

func TestHomeFilesAreMasked(t *testing.T) {
	m, _ := withHome(t, map[string]string{
		".aws/credentials":    "[default]\naws_secret_access_key = aws-Pass1\nregion = eu-west-1\n",
		".kube/config":        "clusters:\n- name: docker-desktop\nusers:\n- name: dev-user\n  user:\n    token: kube-Pass2\n    client-key: /home/dev-user/k8s.pem\n",
		".docker/config.json": `{"auths": {"https://r.example.com/v1/": {"auth": "ZG9ja2VyLVBhc3Mz"}}, "currentContext": "desktop-linux"}`,
		".config/gh/hosts.yml": "github.com:\n    user: some-login\n    oauth_token: gh-Pass4\n" +
			"    users:\n        some-login:\n            oauth_token: gh-Pass5\n",
		".pypirc":                         "[pypi]\nusername = __token__\npassword = pypi-Pass6\n",
		".npmrc":                          "//r.example.com/:_authToken=npm-Pass7\n",
		".ssh/id_ed25519":                 pemKey("OPENSSH PRIVATE KEY", fill(70)),
		".ssh/config":                     "Host prod01.example.com\n",
		".gnupg/gpg.conf":                 "default-key 0123456789ABCDEF0123\n",
		".gnupg/private-keys-v1.d/AB.key": "Key: (private-key (rsa (n #00C0FFEE00C0FFEE00#)))\n",
	}, nil, nil)
	for in, want := range map[string]string{
		"aws-Pass1":            "[REDACTED:KEY:default.aws_secret_access_key]",
		"kube-Pass2":           "[REDACTED:KEY:users.user.token]",
		"ZG9ja2VyLVBhc3Mz":     "[REDACTED:KEY:auths.https://r.example.com/v1/.auth]",
		"gh-Pass4":             "[REDACTED:KEY:github.com.oauth_token]",
		"gh-Pass5":             "[REDACTED:KEY:github.com.users.some-login.oauth_token]",
		"pypi-Pass6":           "[REDACTED:KEY:pypi.password]",
		"npm-Pass7":            "[REDACTED:HOST:r.example.com]",
		fill(70):               "[REDACTED:FILE:~/.ssh/id_ed25519]",
		"00C0FFEE00C0FFEE00":   "00C0FFEE00C0FFEE00",
		"#00C0FFEE00C0FFEE00#": "[REDACTED:FILE:~/.gnupg/private-keys-v1.d/AB.key]",
		// What is no secret in these files stays readable.
		"github.com/some-login/x eu-west-1 docker-desktop dev-user desktop-linux __token__": "",
		"0123456789ABCDEF0123 prod01.example.com /home/dev-user/k8s.pem":                    "",
	} {
		if want == "" {
			want = in
		}
		if got := filter(t, m, in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestUserPatternsOutsideTheProjectAreMasked(t *testing.T) {
	files := map[string]string{
		"work/a.txt":          "one-Pass1",
		"work/deep/b.txt":     "two-Pass2",
		"vault/x/y/c.txt":     "three-Pass3",
		"vault/x/y/open.txt":  "four-Pass4",
		"other/d.txt":         "five-Pass5",
		"other/elsewhere.txt": "six-Pass6",
	}
	m, home := withHome(t, files, []string{"~/work/*.txt", "~/vault/**"}, []string{"~/vault/x/y/open.txt"})
	m.set = m.set.With([]string{filepath.ToSlash(home) + "/other/d.txt"}, nil, "user")
	in := "one-Pass1 two-Pass2 three-Pass3 four-Pass4 five-Pass5 six-Pass6"
	want := "[REDACTED:FILE:~/work/a.txt] two-Pass2 [REDACTED:FILE:~/vault/x/y/c.txt] four-Pass4 [REDACTED:FILE:~/other/d.txt] six-Pass6"
	if got := filter(t, m, in); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLinkedFolderInHomeIsMasked(t *testing.T) {
	m, home := withHome(t, map[string]string{"dotfiles/vault/a.txt": "one-Pass1"}, []string{"~/vault/**"}, nil)
	if err := os.Symlink(filepath.Join(home, "dotfiles", "vault"), filepath.Join(home, "vault")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if got := filter(t, m, "one-Pass1"); got != "[REDACTED:FILE:~/vault/a.txt]" {
		t.Errorf("got %q", got)
	}
}

func TestTooWideAPatternGivesUpAndSaysSo(t *testing.T) {
	files := map[string]string{".aws/credentials": "[d]\naws_secret_access_key = aws-Pass1\n"}
	for i := range 2100 {
		files[fmt.Sprintf("big/%04d.log", i)] = ""
	}
	m, _ := withHome(t, files, []string{"~/**/*.vault"}, nil)
	trace := &core.Trace{}
	out, _, err := m.Filter(core.Action{Trace: trace}, "aws-Pass1")
	if err != nil || !strings.HasPrefix(out.(string), "[REDACTED:") {
		t.Errorf("the other rules go on: %v, %v", out, err)
	}
	last := trace.Sources[len(trace.Sources)-1]
	if last.File != "~/**/*.vault" || last.Skipped != skippedTooMany {
		t.Errorf("got %+v", last)
	}
}
