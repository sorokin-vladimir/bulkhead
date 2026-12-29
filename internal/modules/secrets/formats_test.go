package secrets

import (
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// sample writes a text that matches the pattern, as short as it allows.
func sample(r *rand.Rand, re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		return string(re.Rune)
	case syntax.OpCharClass:
		pair := r.IntN(len(re.Rune) / 2)
		lo, hi := re.Rune[2*pair], re.Rune[2*pair+1]
		return string(lo + rune(r.IntN(int(hi-lo)+1)))
	case syntax.OpCapture:
		return sample(r, re.Sub[0])
	case syntax.OpConcat:
		var out string
		for _, s := range re.Sub {
			out += sample(r, s)
		}
		return out
	case syntax.OpAlternate:
		return sample(r, re.Sub[r.IntN(len(re.Sub))])
	case syntax.OpRepeat:
		return repeat(r, re.Sub[0], re.Min)
	case syntax.OpPlus:
		return repeat(r, re.Sub[0], 3)
	}
	return "" // ?, * and \b may match nothing
}

func repeat(r *rand.Rand, re *syntax.Regexp, n int) string {
	var b strings.Builder
	for range n {
		b.WriteString(sample(r, re))
	}
	return b.String()
}

func samplePattern(t *testing.T, r *rand.Rand, pattern string) string {
	t.Helper()
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		t.Fatalf("%s: %v", pattern, err)
	}
	return sample(r, re)
}

// Every start of every format is found, under its own name and not under
// that of another format it looks like, and only as a word of its own.
func TestEveryFormatIsMasked(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	m := newMasker(nil)
	for _, f := range formats {
		for _, begin := range f.starts {
			for range 20 {
				rest := samplePattern(t, r, f.rest)
				if f.weak && !mixed(rest) {
					continue
				}
				token := samplePattern(t, r, f.lead) + begin + rest
				want := stub(kindFormat, f.kind)
				if f.address {
					want = begin + want
				}
				for _, around := range []string{"key: %", `{"k":"%"}`, "K=% x", "a\n%\nb", `x\n%`, "\x1b[1m%\x1b[0m"} {
					in := strings.ReplaceAll(around, "%", token)
					if got, _ := m.maskTokens(in); got != strings.ReplaceAll(around, "%", want) {
						t.Errorf("%s: %q became %q", f.kind, in, got)
					}
				}
				if f.lead == "" && !f.address && wordByte(begin[0]) {
					if got, _ := m.maskTokens("disk" + token); strings.HasPrefix(got, "disk[") {
						t.Errorf("%s: taken out of a longer word, %q became %q", f.kind, "disk"+token, got)
					}
				}
				if got, _ := m.maskTokens("the " + begin + " prefix, " + begin + "abc, " + begin + "..."); strings.Contains(got, "REDACTED") {
					t.Errorf("%s: the start alone became %q", f.kind, got)
				}
			}
		}
	}
}

func TestFormatsLookedUpByFirstBytes(t *testing.T) {
	name := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	for _, f := range formats {
		if !name.MatchString(f.kind) {
			t.Errorf("%q is no good name for a stub", f.kind)
		}
		for _, s := range f.starts {
			if len(s) < 2 {
				t.Errorf("%s: %q is too short to look up", f.kind, s)
			}
		}
	}
}

func TestWhatOnlyResemblesAKeyStays(t *testing.T) {
	m := newMasker(nil)
	for _, s := range []string{
		"npm_" + strings.Repeat("x", 36), "sk-ant-your-api-key-goes-here-please", "glpat-" + strings.Repeat("X", 20),
		"pk_live_" + fill(24), "sk_test_" + fill(24), "pk.eyJ1Ijoi" + fill(40) + "." + fill(22), "sb_publishable_" + fill(31), "phc_" + fill(43),
		"FLWPUBK_TEST-" + fill(32), "pubkey-" + strings.Repeat("0a", 16),
		// Weak formats next to ordinary names.
		"key_" + "description_of_the_service_account", "app_settings_for_production_and_staging_2024",
		"fc-" + "cache-1", "live_" + "reload_enabled_for_all_templates", "SKIP", "API-GATEWAY-CONFIGURATION-V2", "tk_" + "widget",
		"dose-dependent", "dapier", "cioran", "EXOTIC", "oy2", "K8s", "EAAA", "hash 4b1d" + strings.Repeat("0a", 18),
		"git show 4b1d0c9f8e7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c", "sig_atomic_t", "re_compile_pattern_internal_function",
		"db-postgres-primary-0", "box_shadow", "pat.tern", "prod:eu-west-1|main", "1000.0", "t1.micro", "sha256:" + strings.Repeat("0a", 32),
		"at 10:AAPL", "na1.example.com", "web_1", "cu_", "st.executeQuery", "dev:app|x",
	} {
		if got, changed := m.maskTokens(s); changed {
			t.Errorf("%q changed to %q", s, got)
		}
	}
}

func TestAFormatCanBeIgnored(t *testing.T) {
	root, home := t.TempDir(), t.TempDir()
	m := New(rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), home).
		IgnoreFormats([]string{"github-token", kindPrivateKey, "no-such-format"})
	token := "ghp_" + fill(36)
	pem := pemKey("PRIVATE KEY", fill(64)+"\n"+fill(64))
	text := token + " " + "glpat-" + fill(20) + "\n" + pem
	got, _, err := m.Filter(core.Action{Kind: core.Command, Cwd: root}, text)
	if err != nil {
		t.Fatal(err)
	}
	if want := token + " [REDACTED:FORMAT:gitlab-token]\n" + pem; got != want {
		t.Errorf("got %q", got)
	}
	// A value bulkhead knows is masked whatever it looks like.
	a := core.Action{Kind: core.Command, Cwd: root, Env: []string{"GITHUB_TOKEN=" + token}}
	if got, _, _ := m.Filter(a, token); got != "[REDACTED:ENV:GITHUB_TOKEN]" {
		t.Errorf("a known value: got %q", got)
	}
}

// A start over and over must not make masking read the rest of the text for
// each of them.
func TestFormatsStayFastOnRepeatedStarts(t *testing.T) {
	skipTimed(t)
	const size = 1 << 15
	m := newMasker(nil)
	seen := map[string]bool{}
	for _, f := range formats {
		for _, s := range f.starts {
			for _, unit := range []string{s, s + "-", s + "_", s + ".", s + "1.", s + "a1-"} {
				if seen[unit] {
					continue
				}
				seen[unit] = true
				text := strings.Repeat(unit, size/len(unit))
				begin := time.Now()
				m.maskTokens(text)
				if took := time.Since(begin); took > 500*time.Millisecond {
					t.Errorf("%s: %q repeated to 32 KB takes %s", f.kind, unit, took)
				}
			}
		}
	}
}
