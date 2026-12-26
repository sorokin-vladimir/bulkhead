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

// loggedKeyLine is a line of a private key behind what a log puts in front.
var loggedKeyLine = regexp.MustCompile(`^(.*[ \t|])([A-Za-z0-9+/=]+)[ \t]*\r?$`)

// maxLoggedKey is longer than any private key with what a log puts in front of
// its lines.
const maxLoggedKey = 32 << 10

// maskLoggedKeys masks private keys in a log, where every line starts with a
// time or the name of a pod, so that no block stands in one piece.
func (m *masker) maskLoggedKeys(s string) (string, bool) {
	var b strings.Builder
	done := 0
	for _, mark := range pemBegin.FindAllStringIndex(s, -1) {
		if mark[0] < done {
			continue
		}
		body := s[mark[1]:min(len(s), mark[1]+maxLoggedKey)]
		end := pemEnd.FindStringIndex(body)
		if end == nil {
			continue
		}
		parts := loggedKey(body[:end[0]])
		if parts == nil {
			continue
		}
		for _, p := range parts {
			b.WriteString(s[done : mark[1]+p.from])
			b.WriteString(stub(kindFormat, kindPrivateKey))
			done = mark[1] + p.to
		}
		m.count(Secret{Kind: kindFormat, Name: kindPrivateKey})
	}
	if done == 0 {
		return s, false
	}
	b.WriteString(s[done:])
	return b.String(), true
}

// loggedKey is where the parts of the key stand between its two marks, or nil
// when it is not behind anything, or not a key.
func loggedKey(body string) []span {
	var parts []span
	at := 0
	lines := strings.Split(body, "\n")
	// The first line ends the mark, the last one is in front of the other.
	for i, l := range lines[:len(lines)-1] {
		if i > 0 {
			p := loggedKeyLine.FindStringSubmatchIndex(l)
			if p == nil || i < len(lines)-2 && p[5]-p[4] < minKeyLine {
				return nil
			}
			parts = append(parts, span{from: at + p[4], to: at + p[5]})
		}
		at += len(l) + 1
	}
	if len(parts) == 1 && parts[0].to-parts[0].from < minKeyLine {
		return nil // the last word of a sentence
	}
	return parts
}

// maskTokens replaces private keys and every secret of a known format in s
// with a stub that names the format.
func (m *masker) maskTokens(s string) (string, bool) {
	keys := false
	if strings.Contains(s, "PRIVATE KEY") && !m.ignored[kindPrivateKey] {
		s, keys = m.maskLoggedKeys(s)
		s = pemBlock.ReplaceAllStringFunc(s, func(string) string {
			keys = true
			m.count(Secret{Kind: kindFormat, Name: kindPrivateKey})
			return stub(kindFormat, kindPrivateKey)
		})
	}
	s, tokens := m.maskFormats(s)
	return s, keys || tokens
}
