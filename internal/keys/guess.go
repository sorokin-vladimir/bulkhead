package keys

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// minGuess is the shortest piece of unstructured text taken for a secret.
// Shorter ones, and ones without both letters and digits, are mostly names
// and versions.
const minGuess = 12

var (
	pemBlock  = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]+)-----.*?-----END ([A-Z0-9 ]+)-----`)
	fileName  = regexp.MustCompile(`\.[a-z][a-z0-9]{0,5}$`)
	timestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}`)
)

// guess returns the pieces of a text of no known format that look like a
// secret: the whole text when it is one word, else private key blocks and
// long pieces with letters and digits that are neither paths nor file names.
func guess(text string) []string {
	if words := strings.Fields(text); len(words) == 1 {
		return []string{unquote(words[0])}
	}
	var out []string
	text = pemBlock.ReplaceAllStringFunc(text, func(block string) string {
		// Certificates and public keys are no secret.
		if strings.Contains(block, "PRIVATE KEY") {
			out = append(out, block)
		}
		return "\n"
	})
	return append(out, Pieces(text)...)
}

// Pieces returns the long pieces of text with letters and digits that are
// neither paths nor file names, and the passwords of URLs.
func Pieces(text string) []string {
	var out []string
	for _, word := range strings.Fields(text) {
		word = strings.Trim(word, "\"'`<>()[]{},;")
		if strings.Contains(word, "://") {
			if u, err := url.Parse(word); err == nil {
				if u.User != nil {
					if pw, ok := u.User.Password(); ok {
						out = append(out, pw)
					}
				}
				continue
			}
		}
		for _, piece := range strings.FieldsFunc(word, isSeparator) {
			piece = strings.TrimRight(piece, ".:!?")
			if !looksSecret(piece) {
				continue
			}
			out = append(out, piece)
			// user:password shows up in output without the user, too.
			if i := strings.LastIndexByte(piece, ':'); i >= 0 && looksSecret(piece[i+1:]) {
				out = append(out, piece[i+1:])
			}
		}
	}
	return out
}

func isSeparator(r rune) bool { return strings.ContainsRune("\"'`<>()[]{}|=,;", r) }

func looksSecret(s string) bool {
	if len(s) < minGuess || timestamp.MatchString(s) || fileName.MatchString(s) {
		return false
	}
	for _, prefix := range []string{"/", "./", "../", "~/"} {
		if strings.HasPrefix(s, prefix) {
			return false
		}
	}
	return strings.ContainsFunc(s, unicode.IsLetter) && strings.ContainsFunc(s, unicode.IsDigit)
}
