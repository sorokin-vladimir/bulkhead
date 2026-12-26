package secrets

import (
	"regexp"
	"strings"
)

// escape is a sequence whose last letter or digit belongs to it and not to
// the word that follows: a terminal code, as it is or spelled out, an escaped
// character of JSON and the like, an encoded one of a URL.
const escape = `(?:\x1b|\\(?:x1[bB]|u001[bB]|033|e))\[[0-9;?]*[A-Za-z]|\\[abefnrtv]|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}`

// maxEscape is longer than any escape worth looking back for.
const maxEscape = 40

var endsInEscape = regexp.MustCompile(`(?:` + escape + `)$`)

// pemMark is the line that opens or closes a private key block.
func pemMark(edge string) string {
	return `-----` + edge + ` (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`
}

// The key must hold one full base64 line, so a mention of the markers stays.
// A block cut short, as by head, is masked as far as it goes.
var pemBlock = regexp.MustCompile(pemMark("BEGIN") +
	`[^"'` + "`" + `]{0,300}?[A-Za-z0-9+/=]{40,}` +
	`(?:[^-"'` + "`" + `]*` + pemMark("END") + `|(?:[^A-Za-z0-9+/="'-]+(?:[nr\d]+\W+)?[A-Za-z0-9+/=]{16,})*)`)

// maskTokens replaces private keys and every secret of a known format in s
// with a stub that names the format.
func (m *masker) maskTokens(s string) (string, bool) {
	keys := false
	if strings.Contains(s, "PRIVATE KEY") && !m.ignored[kindPrivateKey] {
		s = pemBlock.ReplaceAllStringFunc(s, func(string) string {
			keys = true
			m.count(Secret{Kind: kindFormat, Name: kindPrivateKey})
			return stub(kindFormat, kindPrivateKey)
		})
	}
	s, tokens := m.maskFormats(s)
	return s, keys || tokens
}
