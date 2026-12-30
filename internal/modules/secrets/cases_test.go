package secrets

import (
	"hash/fnv"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// maskCase is one line of a file in testdata/masking.
type maskCase struct {
	line    int
	group   string
	todo    bool
	text    string
	want    string // text with hiddenMark for every secret
	secrets []string
}

const hiddenMark = "[HIDDEN]"

var (
	anyStub     = regexp.MustCompile(`\[REDACTED:[A-Z]+:[^\]\n]*\]`)
	placeholder = regexp.MustCompile(`\{(pw|(?:an|hex|up|dg|b64x)\d+)\}`)
	markedPart  = regexp.MustCompile(`(?s)<<(.*?)>>`)
)

// expand fills in the placeholders of a line, the same way on every run, so
// that the repository holds no text a secret scanner would report.
func expand(line string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(line))
	r := rand.New(rand.NewPCG(h.Sum64(), 1))
	const lower, upper, digit = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	pick := func(set string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = set[r.IntN(len(set))]
		}
		return string(b)
	}
	return placeholder.ReplaceAllStringFunc(line, func(p string) string {
		p = strings.Trim(p, "{}")
		if p == "pw" {
			return pick(upper, 1) + pick(lower, 5) + "-" + pick(lower, 4) + pick(digit, 3)
		}
		kind := strings.TrimRight(p, digit)
		n, _ := strconv.Atoi(p[len(kind):])
		switch kind {
		case "hex":
			return pick(digit+"abcdef", n)
		case "up":
			return pick(upper+"234567", n)
		case "dg":
			return "1" + pick(digit, n-1)
		case "b64x":
			return pick(lower+upper+digit+"+/", n)
		}
		return pick(lower+upper+digit, n-3) + "a7Z"
	})
}

func readCases(t testing.TB, name string) []maskCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "masking", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []maskCase
	group, todo := "", false
	// A checkout on Windows may end lines in \r\n.
	for i, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		switch {
		case line == "" || strings.HasPrefix(line, "//"):
			continue
		case strings.HasPrefix(line, "# "):
			group, todo = strings.CutSuffix(line[2:], " todo")
			continue
		case !strings.HasPrefix(line, "+ ") && !strings.HasPrefix(line, "= "):
			t.Fatalf("%s:%d: neither a group nor a case", name, i+1)
		}
		text, err := strconv.Unquote(`"` + strings.ReplaceAll(expand(line[2:]), `"`, `\x22`) + `"`)
		if err != nil {
			t.Fatalf("%s:%d: %v", name, i+1, err)
		}
		c := maskCase{line: i + 1, group: group, todo: todo, text: text, want: text}
		if line[0] == '+' {
			for _, m := range markedPart.FindAllStringSubmatch(text, -1) {
				c.secrets = append(c.secrets, m[1])
			}
			c.text = markedPart.ReplaceAllString(text, "$1")
			c.want = markedPart.ReplaceAllString(text, hiddenMark)
		}
		if (line[0] == '+') != (len(c.secrets) > 0) {
			t.Fatalf("%s:%d: a + line marks a secret, a = line does not", name, i+1)
		}
		out = append(out, c)
	}
	return out
}

func TestMaskingCases(t *testing.T) {
	failed := map[string]int{}
	groups := map[string]bool{}
	for _, c := range readCases(t, "cases.txt") {
		groups[c.group] = c.todo
		got := post(t, c.text)
		// A stub that was there before is no change.
		if got == c.text && len(c.secrets) == 0 || got != c.text && anyStub.ReplaceAllString(got, hiddenMark) == c.want {
			continue
		}
		failed[c.group]++
		if !c.todo {
			t.Errorf("line %d, %s: %q became %q", c.line, c.group, c.text, got)
		}
	}
	for group, todo := range groups {
		if todo && failed[group] == 0 {
			t.Errorf("%s: every case passes, so take the todo off", group)
		}
	}
}

// TestMaskingHeldOut only reports a score, and on purpose not which case
// failed: go test -v -run HeldOut ./internal/modules/secrets
func TestMaskingHeldOut(t *testing.T) {
	var secrets, hidden, harmless, changed int
	for _, c := range readCases(t, "heldout.txt") {
		got := post(t, c.text)
		if len(c.secrets) == 0 {
			harmless++
			if got != c.text {
				changed++
			}
		}
		for _, s := range c.secrets {
			secrets++
			if !strings.Contains(got, s) {
				hidden++
			}
		}
	}
	t.Logf("hidden %d of %d secrets, changed %d of %d harmless texts", hidden, secrets, changed, harmless)
}

// skipTimed leaves out a test with a time limit under the race detector, which
// makes masking some twenty times slower. The test runs without it in mise run
// check and in CI on Windows.
func skipTimed(t *testing.T) {
	t.Helper()
	if raceDetector {
		t.Skip("the race detector is too slow for time limits")
	}
}

// Masking runs on every tool call, so no output may make it slow: a rule that
// goes back over the text for every match takes minutes on these.
func TestMaskingTimeGrowsWithTheLengthOnly(t *testing.T) {
	skipTimed(t)
	const size = 1 << 20
	for _, unit := range []string{
		"a", "=", "sk-", "ghp_", "xoxb-1-", "eyJ", "-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN ", "\\n", "%41",
		"password=", "\"password\":", "://a:", "{\"a\":", "- name: ", "\x1b[0m", cutMark, "tok-7f3a", "tok-7f3a" + cutMark, "\xff",
		"password: ", "password=\"", "Cookie: a=", "Authorization: Bearer ", "--password ", "<password>", "password: |\n", "password: &a ", "value: ", "name: a\nvalue: ",
		"kind: Secret\ndata:\n", "kind: Secret\n", "data:\n  a: b\n", "- kind: Secret\n  data:\n    a: bcd\n", `{"kind":"Secret"`, "@", "://a@", "://a:b", "://a:b7/@", "b7/@", "://a:b7/" + strings.Repeat("@", 1000), "curl -u a", "?sig=",
		"-----BEGIN " + "PRIVATE KEY-----\nx ", "password is 1\n", "\\", "\\\"", "= ", "x-y: ",
	} {
		text := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		postCut(t, "tok-7f3a9c11", text)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%q repeated to 1 MB takes %s", unit, took)
		}
	}
}

func FuzzMasking(f *testing.F) {
	for _, c := range readCases(f, "cases.txt") {
		f.Add(c.text, "")
	}
	f.Add("key Zq7-mango"+cutMark, "-River42 x")
	f.Add("-----BEGIN "+"PRIVATE KEY-----\n"+fill(64), "\n-----END "+"PRIVATE KEY-----")
	const value = "Zq7-mango-River42"
	m := newMasker(EnvSecrets([]string{"ACME_API_KEY=" + value}))
	m.cut = regexp.MustCompile(`…\d+ tokens truncated…`)
	m.named = true
	f.Fuzz(func(t *testing.T, before, after string) {
		text := before + " " + value + " " + after
		once, changed := m.mask(text)
		if !changed || strings.Contains(once, " "+value+" ") {
			t.Fatalf("a known value stays in %q", once)
		}
		// By names a second look may find more, since a stub ends what was
		// one long value before.
		m.named = false
		defer func() { m.named = true }()
		once, _ = m.mask(text)
		if again, _ := m.mask(once); again != once {
			t.Fatalf("masked twice, %q becomes %q", once, again)
		}
	})
}
