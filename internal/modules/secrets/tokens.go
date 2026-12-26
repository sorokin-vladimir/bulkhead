package secrets

import (
	"regexp"
	"slices"
	"strings"
)

// escape is a sequence whose last letter or digit belongs to it and not to
// the word that follows: a terminal code, as it is or spelled out, an escaped
// character of JSON and the like, an encoded one of a URL.
const escape = `(?:\x1b|\\(?:x1[bB]|u001[bB]|033|e))\[[0-9;?]*[A-Za-z]|\\[abefnrtv]|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}`

// before is what may stand in front of a token. A letter may not, so that
// "task-..." is not taken for "sk-...", unless it ends an escape.
const before = `(^|[^A-Za-z0-9]|` + escape + `)`

// maxEscape is longer than any escape worth looking back for.
const maxEscape = 40

var endsInEscape = regexp.MustCompile(`(?:` + escape + `)$`)

// pemMark is the line that opens or closes a private key block.
func pemMark(edge string) string {
	return `-----` + edge + ` (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`
}

// tokenFormats are secrets that their format alone gives away, wherever they
// come from. Each needs a fixed prefix, a length and a charset: a looser rule
// would garble ordinary output.
var tokenFormats = []struct {
	kind string
	// hints are literals one of which every match holds: looking for them
	// first spares most output the regexp, which runs on every tool call.
	hints []string
	re    *regexp.Regexp
}{
	// The key must hold one full base64 line, so a mention of the markers
	// stays. A block cut short, as by head, is masked as far as it goes.
	{kindPrivateKey, []string{"PRIVATE KEY"}, regexp.MustCompile(`()` + pemMark("BEGIN") +
		`[^"'` + "`" + `]{0,300}?[A-Za-z0-9+/=]{40,}` +
		`(?:[^-"'` + "`" + `]*` + pemMark("END") + `|(?:[^A-Za-z0-9+/="'-]+(?:[nr\d]+\W+)?[A-Za-z0-9+/=]{16,})*)`)},
	{"github-token", []string{"ghp_", "gho_", "ghu_", "ghr_", "ghs_", "github_pat_"}, regexp.MustCompile(before + `(?:gh[pour]_[A-Za-z0-9]{36,}|ghs_[A-Za-z0-9_.-]{35,}[A-Za-z0-9_-]|github_pat_[A-Za-z0-9_]{50,})`)},
	{"anthropic-key", []string{"sk-ant-"}, regexp.MustCompile(before + `sk-ant-[A-Za-z0-9_-]{40,}`)},
	{"openai-key", []string{"sk-"}, regexp.MustCompile(before + `sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{40,})`)},
	{"aws-access-key-id", []string{"AKIA", "ASIA"}, regexp.MustCompile(before + `(?:AKIA|ASIA)[A-Z2-7]{16}\b`)},
	{"slack-token", []string{"xox"}, regexp.MustCompile(before + `xox[abeoprs]-[0-9]+-[A-Za-z0-9-]{20,}`)},
	{"stripe-key", []string{"k_live_"}, regexp.MustCompile(before + `[sr]k_live_[A-Za-z0-9]{24,}`)},
}

// maskTokens replaces every token of a known format in s with
// a stub that names the format. Keys that end in EXAMPLE are the ones the AWS
// docs use.
func (m *masker) maskTokens(s string) (string, bool) {
	changed := false
	for _, f := range tokenFormats {
		if !slices.ContainsFunc(f.hints, func(h string) bool { return strings.Contains(s, h) }) {
			continue
		}
		s = f.re.ReplaceAllStringFunc(s, func(token string) string {
			if strings.HasSuffix(token, "EXAMPLE") {
				return token
			}
			changed = true
			m.count(Secret{Kind: kindFormat, Name: f.kind})
			return f.re.FindStringSubmatch(token)[1] + stub(kindFormat, f.kind)
		})
	}
	return s, changed
}
