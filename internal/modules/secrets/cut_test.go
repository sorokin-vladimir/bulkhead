package secrets

import (
	"regexp"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

const cutMark = "…8000 tokens truncated…"

// postCut runs output with a gap through the filter; the environment holds
// one known value.
func postCut(t *testing.T, value, output string) string {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	m := New(rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), home)
	a := core.Action{Kind: core.Command, Cwd: root, Env: []string{"ACME_API_KEY=" + value},
		Cut: regexp.MustCompile(`…\d+ tokens truncated…`)}
	out, _, err := m.Filter(a, output)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := out.(string)
	return s
}

func TestAValueCutByTheHostIsMasked(t *testing.T) {
	const value = "Zq7-mango-River42"
	const want = "[REDACTED:ENV:ACME_API_KEY]"
	for i := minCut; i < len(value); i++ {
		if got := postCut(t, value, "key "+value[:i]+cutMark+"end"); got != "key "+want+cutMark+"end" {
			t.Errorf("start of %d: got %q", i, got)
		}
		if got := postCut(t, value, "key"+cutMark+value[len(value)-i:]+" end"); got != "key"+cutMark+want+" end" {
			t.Errorf("end of %d: got %q", i, got)
		}
	}
	both := value[:9] + cutMark + value[5:]
	if got := postCut(t, value, both); got != want+cutMark+want {
		t.Errorf("both sides: got %q", got)
	}
	if got := postCut(t, value, value+cutMark+value); got != want+cutMark+want {
		t.Errorf("whole values at the gap: got %q", got)
	}
	twoGaps := "a " + value[:9] + cutMark + "middle" + cutMark + value[9:] + " b"
	if got := postCut(t, value, twoGaps); got != "a "+want+cutMark+"middle"+cutMark+want+" b" {
		t.Errorf("two gaps: got %q", got)
	}
}

func TestATokenCutByTheHostIsMasked(t *testing.T) {
	const value = "Zq7-mango-River42"
	token := "ghp_" + fill(36)
	for _, n := range []int{8, 12, 20, 38} {
		if got := postCut(t, value, "t="+token[:n]+cutMark+"end"); got != "t=[REDACTED:FORMAT:github-token]"+cutMark+"end" {
			t.Errorf("start of %d: got %q", n, got)
		}
	}
	// Nothing tells what the end of a token belongs to.
	if got := postCut(t, value, "t"+cutMark+token[10:]+"\nend"); got != "t"+cutMark+"[REDACTED:FORMAT:looks-secret]\nend" {
		t.Errorf("end: got %q", got)
	}
}

func TestAPrivateKeyCutByTheHostIsMasked(t *testing.T) {
	const value = "Zq7-mango-River42"
	const want = "[REDACTED:FORMAT:private-key]"
	lines := strings.Split(pemKey("PRIVATE KEY", strings.Repeat(fill(64)+"\n", 6)+"c2hvcnQ="), "\n")
	for name, nl := range map[string]string{"plain": "\n", "escaped": `\n`, "CRLF": "\r\n"} {
		key := strings.Join(lines, nl)
		begin := len(lines[0]) + len(nl)
		for _, at := range []int{begin + 10, begin + 64, begin + 100, len(key) - 60, len(key) - 30} {
			got := postCut(t, value, "before "+key[:at]+cutMark+key[at:]+" after")
			if got != "before "+want+cutMark+want+" after" {
				t.Errorf("%s, cut at %d: got %q", name, at, got)
			}
		}
	}
}

func TestOrdinaryTextAtTheGapStays(t *testing.T) {
	const value = "Zq7-mango-River42"
	for _, s := range []string{
		"this is an exam" + cutMark + "ld be truncated",
		"install sk-learn" + cutMark + "r42 items",
		"Zq7" + cutMark + "r42",
		"fooZq7-mango" + cutMark + "River42bar",
		"2026-12-26T10:00" + cutMark + "2026-12-26T10:00:00Z INFO done",
		"src/a.go" + cutMark + "/usr/lib/python3.12/site.py line 12",
		cutMark, cutMark + cutMark, "a" + cutMark, cutMark + "a",
		"see -----BEGIN " + "PRIVATE KEY----- in the docs for how it" + cutMark + "x",
	} {
		if got := postCut(t, value, s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
	// Without a host that cuts, the words of a mark mean nothing.
	in := "key Zq7-mango" + cutMark
	if got := post(t, in); got != in {
		t.Errorf("no mark set: got %q", got)
	}
}
