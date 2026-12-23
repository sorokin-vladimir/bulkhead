package keys

import (
	"reflect"
	"strings"
	"testing"
)

func TestDotenv(t *testing.T) {
	src := `# database
DB_URL=postgres://u:hunter2@h/db
export API_TOKEN="tok-123"
EMPTY=
QUOTED_EMPTY=""
MULTI="line one
line two"
  SPACED = value
not a key line
`
	got, err := Parse(".env", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []Key{
		{"DB_URL", true},
		{"API_TOKEN", true},
		{"EMPTY", false},
		{"QUOTED_EMPTY", false},
		{"MULTI", true},
		{"SPACED", true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestJSONFlattensNestedKeys(t *testing.T) {
	src := `{"db": {"user": "admin", "password": "hunter2"}, "token": "", "ports": [1, 2], "off": null}`
	got, err := Parse("config.json", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []Key{
		{"db.password", true},
		{"db.user", true},
		{"off", false},
		{"ports", true},
		{"token", false},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestTOML(t *testing.T) {
	src := "token = \"abc\"\n[db]\npassword = \"hunter2\"\nempty = \"\"\n"
	got, err := Parse("secrets.toml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []Key{{"db.empty", false}, {"db.password", true}, {"token", true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestINI(t *testing.T) {
	src := "; comment\nglobal = 1\n[aws]\nkey_id = AKIA\nsecret: hunter2\nempty =\n"
	got, err := Parse("credentials.ini", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []Key{{"global", true}, {"aws.key_id", true}, {"aws.secret", true}, {"aws.empty", false}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestFormatByName(t *testing.T) {
	cases := map[string]Format{
		".env":               Dotenv,
		".env.production":    Dotenv,
		"prod.env":           Dotenv,
		"a/b/config.json":    JSON,
		"x.toml":             TOML,
		"credentials.ini":    INI,
		"app.cfg":            INI,
		"x/.aws/credentials": INI,
		"x/.kube/config":     YAML,
		"b.yml":              YAML,
		"x/.netrc":           Netrc,
		".pgpass":            Pgpass,
		".git-credentials":   GitCredentials,
		".npmrc":             Npmrc,
		"credentials":        Unknown,
		"deploy.pem":         Unknown,
	}
	for name, want := range cases {
		if got := FormatOf(name); got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

func TestRenderNeverShowsValues(t *testing.T) {
	src := "DB_PASSWORD=hunter2\nEMPTY=\n"
	got, err := Parse(".env", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	out := Render(got)
	if strings.Contains(out, "hunter2") {
		t.Fatalf("value leaked: %q", out)
	}
	if out != "DB_PASSWORD  set\nEMPTY        empty\n" {
		t.Errorf("got %q", out)
	}
}

func TestValuesFeedMaskingOnly(t *testing.T) {
	cases := map[string]string{
		".env":            "TOKEN=\"tok-123\"\nURL=postgres://u:hunter2@h/db\nMULTI=\"a\nb\"\nEMPTY=\n",
		"c.json":          `{"db": {"password": "hunter2"}, "list": ["one-1", "two-2"], "n": 5}`,
		"c.toml":          "[db]\npassword = \"hunter2\"\n",
		"credentials.ini": "[aws]\nsecret = hunter2\n",
	}
	want := map[string]map[string][]string{
		".env":            {"TOKEN": {"tok-123"}, "URL": {"postgres://u:hunter2@h/db"}, "MULTI": {"a\nb"}},
		"c.json":          {"db.password": {"hunter2"}, "list": {"one-1", "two-2"}, "n": {"5"}},
		"c.toml":          {"db.password": {"hunter2"}},
		"credentials.ini": {"aws.secret": {"hunter2"}},
	}
	for name, src := range cases {
		got := map[string][]string{}
		for _, v := range Values(name, []byte(src)) {
			got[v.Name] = append(got[v.Name], v.Text)
		}
		if !reflect.DeepEqual(got, want[name]) {
			t.Errorf("%s: got %q, want %q", name, got, want[name])
		}
	}
}

func TestBrokenJSONIsAnErrorWithoutContent(t *testing.T) {
	_, err := Parse("c.json", []byte(`{"token": "hunter2"`))
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error leaked the content: %v", err)
	}
}
