package keys

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func values(name string, data []byte) []Value { return Read(name, data).Values }

func TestReadTellsHowItWent(t *testing.T) {
	for _, tc := range []struct {
		name, src       string
		format          string
		guessed, binary bool
	}{
		{"a.yml", "a: b\n", "yaml", false, false},
		{"a.yml", "a: [\n", "yaml", true, false},
		{"prod", "A=b\n", "dotenv", false, false},
		{"prod", "just words\n", "unknown", true, false},
		{"x.p12", "\x00", "unknown", false, true},
	} {
		got := Read(tc.name, []byte(tc.src))
		if got.Format.String() != tc.format || got.Guessed != tc.guessed || got.Binary != tc.binary {
			t.Errorf("%s %q: got %+v", tc.name, tc.src, got)
		}
	}
}

// flat writes values as "KIND name=text" lines, for comparing.
func flat(values []Value) []string {
	var out []string
	for _, v := range values {
		out = append(out, string(v.Kind)+" "+v.Name+"="+v.Text)
	}
	return out
}

func TestValuesOfKnownFormats(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"db.yml", "db:\n  password: hunter2\n  port: 0123456789\nlist: [one-1, two-2]\nempty:\n",
			[]string{"KEY db.password=hunter2", "KEY db.port=0123456789", "KEY list=one-1", "KEY list=two-2"}},
		{"two.yaml", "a: x1\n---\nb: |\n  line 1\n  line 2\n", []string{"KEY a=x1", "KEY b=line 1\nline 2\n"}},
		{"anchor.yaml", "a: &x hunter2\nb: *x\n", []string{"KEY a=hunter2", "KEY b=hunter2"}},
		{"home/.kube/config", "users:\n- name: dev\n  user:\n    token: hunter2\n",
			[]string{"KEY users.user.token=hunter2"}},
		{"c.json", `{"id": 12345678901234567890, "users": [{"token": "hunter2"}]}`,
			[]string{"KEY id=12345678901234567890", "KEY users.token=hunter2"}},
		{"c.toml", "[[users]]\ntoken = \"hunter2\"\n", []string{"KEY users.token=hunter2"}},
		{".netrc", "# mine\nmachine a.example.com login me password hunter2\ndefault\n  login x\n  password \"tr0ub 4dor\"\n",
			[]string{"HOST a.example.com=hunter2", "HOST default=tr0ub 4dor"}},
		{".pgpass", "# mine\ndb.example.com:5432:*:app:hunt\\:er2\n",
			[]string{"HOST db.example.com=hunt:er2", "HOST db.example.com=hunt\\:er2"}},
		{".git-credentials", "https://me:p%40ss1@a.example.com\nhttps://tok-123@b.example.com\n",
			[]string{"HOST a.example.com=p@ss1", "HOST b.example.com=tok-123"}},
		{".npmrc", "registry=https://r.example.com/\n//r.example.com/:_authToken=tok-123\n//s.example.com/:_authToken=${NPM_TOKEN}\n_password=hunter2\n",
			[]string{"HOST r.example.com=tok-123", "KEY _password=hunter2"}},
		{"home/.aws/credentials", "[default]\naws_secret_access_key = hunter2\n",
			[]string{"KEY default.aws_secret_access_key=hunter2"}},
	} {
		if got := flat(values(tc.name, []byte(tc.src))); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestValuesGuessedInUnknownFormats(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"one word", "hunter2\n", []string{"FILE =hunter2"}},
		{"one word with padding", "dG9rZW4xMjM=\n", []string{"FILE =dG9rZW4xMjM="}},
		{"dotenv lines only", "# prod\nA=hunter2\n", []string{"KEY A=hunter2"}},
		{"prose", "The old server: login admin, password Kx92mfPq71Lz.\n", []string{"FILE =Kx92mfPq71Lz"}},
		{"prose and a key", "old notes\nTOKEN=hunter2\n", []string{"KEY TOKEN=hunter2"}},
		{"colon without a space", "pass:Kx92mfPq71Lz and more\n", []string{"FILE =pass:Kx92mfPq71Lz", "FILE =Kx92mfPq71Lz"}},
		{"paths and names", "see /var/lib/app01/data ./deploy/node01x and app_v01_final.tar.gz\n", nil},
		{"dates", "changed 2026-01-02T03:04:05Z by hand\n", nil},
		{"words and short pieces", "nothing-to-see here abc123\n", nil},
		{"only the password of a URL", "db is postgres://app01:Kx92mfPq@db01.internal:5432/app01 now\n", []string{"FILE =Kx92mfPq"}},
	} {
		if got := flat(values("secrets/x", []byte(tc.src))); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestBrokenFileFallsBackToTheGuess(t *testing.T) {
	for _, name := range []string{"x.json", "x.yml", "x.toml", ".pgpass", ".git-credentials"} {
		got := flat(values(name, []byte("{{ if }} \"token\": \"Kx92mfPq71Lz\"\n\t- [\n")))
		if !slices.Contains(got, "FILE =Kx92mfPq71Lz") {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// A parser gives up on the whole file for one bad line, and the guess alone
// misses what is short or has no digits.
func TestBrokenYAMLIsReadLineByLine(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want []string
	}{
		"a comment right after a value": {
			"db:\n  password: \"hunter2\"#old\n  user: 'it''s-me' # who\napi: tok-123 # mine\n",
			[]string{"KEY password=hunter2", "KEY user=it's-me", "KEY api=tok-123"},
		},
		"the parent key commented out": {
			"# db:\n  password: hunter2\napi:\n  - \"token\": tok-123\n",
			[]string{"KEY password=hunter2", "KEY token=tok-123"},
		},
		"a document read before the error": {
			"db:\n  password: hunter2\n---\nb: {\ntoken: tok-123\n",
			[]string{"KEY db.password=hunter2", "KEY token=tok-123"},
		},
		"what is no plain value": {
			"a: [\nb: |\nc: *x\nd: {{ .Values.d }}\ne: \"{{ .Values.e }}\"\nf: ~\ng:\n# h: hunter2\ni: \"open\nj: http://x\nk: !!str &y tok-123\n",
			[]string{"KEY j=http://x", "KEY k=tok-123"},
		},
	} {
		c := Read("x.yml", []byte(tc.src))
		if got := flat(c.Values); !c.Guessed || !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}
	if got, err := Parse("x.yml", []byte("a: [\nb: hunter2\n")); err == nil || len(got) != 0 {
		t.Errorf("the names of a broken file are not listed: %+v", got)
	}
}

func TestAKeyWithoutANameCostsNoOtherValue(t *testing.T) {
	for name, src := range map[string]string{
		"x.yml":  "token: hunter2\n: Kx92mfPq71Lz\n",
		"x.json": `{"token": "hunter2", "": "Kx92mfPq71Lz"}`,
	} {
		got := flat(values(name, []byte(src)))
		if want := []string{"KEY token=hunter2", "FILE =Kx92mfPq71Lz"}; !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
		if got, err := Parse(name, []byte(src)); !errors.Is(err, ErrNoNames) || len(got) != 0 {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
}

func TestPrivateKeyIsOneValueAndACertificateNone(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("not a real key, only a test. ", 6)))
	block := func(kind string) string {
		return "-----BEGIN " + kind + "-----\n" + body[:64] + "\n" + body[64:128] + "\n-----END " + kind + "-----"
	}
	got := values("x.pem", []byte(block("CERTIFICATE")+"\n"+block("PRIVATE KEY")+"\n"))
	if len(got) != 1 || got[0].Text != block("PRIVATE KEY") || got[0].Kind != File {
		t.Errorf("got %q", flat(got))
	}
}

func TestBinaryFileHasNoValues(t *testing.T) {
	if got := values("x.p12", []byte("Kx92mfPq71Lz\x00 Kx92mfPq71La")); got != nil {
		t.Errorf("got %q", flat(got))
	}
}

func TestParseShowsNoContentWithoutKeyNames(t *testing.T) {
	for name, src := range map[string]string{
		"x.pem":     "-----BEGIN PRIVATE KEY-----\nabc\nTail0123==\n-----END PRIVATE KEY-----\n",
		"token":     "dG9rZW4xMjM=\n",
		"token2":    "Tail0123==\n",
		"notes":     "TOKEN=hunter2\nand Kx92mfPq71Lz\n",
		"empty":     "",
		"plain.yml": "Kx92mfPq71Lz\n",
	} {
		got, err := Parse(name, []byte(src))
		if err == nil || len(got) != 0 {
			t.Errorf("%s: got %+v, %v", name, got, err)
			continue
		}
		for _, part := range []string{"Tail0123", "dG9r", "TOKEN", "Kx92"} {
			if strings.Contains(err.Error(), part) {
				t.Errorf("%s: the error shows content: %v", name, err)
			}
		}
	}
	if _, err := Parse("notes", []byte("just words here\n")); !errors.Is(err, ErrNoNames) {
		t.Errorf("got %v", err)
	}
}

func TestParseNamesOfNewFormats(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"a.yml":  {"db:\n  password: x\n  user:\nlist:\n- token: a\n- token: b\n", "db.password  set\ndb.user      empty\nlist.token   set\n"},
		".netrc": {"machine a.example.com login me password hunter2\n", "a.example.com  set\n"},
		".npmrc": {"registry=https://r.example.com/\n//r.example.com/:_authToken=tok-123\n", "registry                      set\n//r.example.com/:_authToken  set\n"},
	} {
		got, err := Parse(name, []byte(tc.src))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if squeeze(Render(got)) != squeeze(tc.want) {
			t.Errorf("%s: got %q, want %q", name, Render(got), tc.want)
		}
	}
}

// squeeze makes the comparison independent of the column width.
func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }
