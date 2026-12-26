package secrets

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

func TestNamesCountWhereTheSettingSays(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	m := New(rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), home)
	const text = "DB_PASSWORD=" + "Zebra-42x"
	for _, tc := range []struct {
		setting string
		kind    core.Kind
		masked  bool
	}{
		{"", core.Command, true}, {"", core.Other, true}, {"", core.Read, false}, {"", core.Write, false},
		{NamesAll, core.Command, true}, {NamesAll, core.Read, true}, {NamesAll, core.Write, true},
		{NamesOff, core.Command, false}, {NamesOff, core.Other, false}, {NamesOff, core.Read, false},
	} {
		if tc.setting != "" {
			m = m.MaskNames(tc.setting)
		}
		_, changed, err := m.Filter(core.Action{Kind: tc.kind, Cwd: root}, text)
		if err != nil || changed != tc.masked {
			t.Errorf("%q, kind %v: changed %v, %v", tc.setting, tc.kind, changed, err)
		}
	}
}

// An MCP tool may return an object, where the name and the value are apart.
func TestNamesInADecodedObject(t *testing.T) {
	m := newMasker(nil)
	m.named = true
	hidden := func(name string) string { return stub(kindName, name) }
	got, changed := m.value(map[string]any{
		"password": "Zebra-42x", "user": "app", "port": 5432.0, "token_type": "bearer",
		"headers": map[string]any{"Authorization": "Bearer 0a1b2c3d4e5f"},
		"env":     []any{map[string]any{"name": "DB_PASSWORD", "value": "Zebra-42x"}, map[string]any{"name": "HOST", "value": "db-42x"}},
		"note":    "password: ${DB_PASSWORD}",
	})
	want := map[string]any{
		"password": hidden("password"), "user": "app", "port": 5432.0, "token_type": "bearer",
		"headers": map[string]any{"Authorization": hidden("Authorization")},
		"env":     []any{map[string]any{"name": "DB_PASSWORD", "value": hidden("value")}, map[string]any{"name": "HOST", "value": "db-42x"}},
		"note":    "password: ${DB_PASSWORD}",
	}
	if !changed || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

// Two Secrets may use the same key for different values.
func TestEverySecretOfAListIsMasked(t *testing.T) {
	m := newMasker(nil)
	m.named = true
	for _, text := range []string{
		`{"kind":"List","items":[{"kind":"Secret","data":{"conf":"Zmlyc3Q="}},{"kind":"Secret","data":{"conf":"c2Vjb25k"}},{"kind":"ConfigMap","data":{"conf":"cGxhaW4="}}]}`,
		`{"kind":"SecretList","items":[{"data":{"conf":"Zmlyc3Q="}},{"data":{"conf":"c2Vjb25k"}}]}`,
		"items:\n- apiVersion: v1\n  data:\n    conf: Zmlyc3Q=\n  kind: Secret\n- apiVersion: v1\n  data:\n    conf: cGxhaW4=\n  kind: ConfigMap\n- apiVersion: v1\n  data:\n    conf: c2Vjb25k\n  kind: Secret\n",
	} {
		got, _ := m.mask(text)
		if strings.Contains(got, "Zmlyc3Q=") || strings.Contains(got, "c2Vjb25k") {
			t.Errorf("a value stays: %q", got)
		}
		if strings.Contains(text, "ConfigMap") && !strings.Contains(got, "cGxhaW4=") {
			t.Errorf("a ConfigMap is no Secret: %q", got)
		}
	}
}

func TestAPrivateKeyInALogIsMasked(t *testing.T) {
	const prefix = "2026-01-01T00:00:00Z api-pod "
	key := pemKey("PRIVATE KEY", fill(64)+"\n"+fill(64)+"\nc2hvcnQ=")
	text := prefix + strings.ReplaceAll(key, "\n", "\n"+prefix) + "\n" + prefix + "started"
	got := post(t, text)
	if strings.Contains(got, fill(16)) || strings.Contains(got, "c2hvcnQ") || !strings.HasSuffix(got, prefix+"started") {
		t.Errorf("got %q", got)
	}
	// A sentence between two mentions of the marks is no key.
	plain := "see -----BEGIN " + "PRIVATE KEY-----\nand then some words\nup to -----END " + "PRIVATE KEY-----"
	if got := post(t, plain); got != plain {
		t.Errorf("got %q", got)
	}
}

func TestNamedStubsStayOutOfTheJournal(t *testing.T) {
	m := newMasker(nil)
	m.named = true
	m.replaced = map[core.Replaced]int{}
	m.mask("canaryname_password=Zebra-42x")
	for r := range m.replaced {
		if strings.Contains(r.Source, "canary") {
			t.Errorf("the name of a key is counted: %+v", r)
		}
	}
	if len(m.replaced) != 1 {
		t.Errorf("got %+v", m.replaced)
	}
}
