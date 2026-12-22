package secrets

import (
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Secret is a value from a protected file and the key it belongs to.
type Secret struct {
	Name  string
	Value string
}

const (
	// minSecret is the shortest value worth masking: shorter ones (true, 5432)
	// are not secrets, and masking them would garble ordinary output.
	minSecret = 6
	// minPassphrase is the length from which a value of one character class
	// counts too, such as a passphrase of plain words.
	minPassphrase = 16
	// maxSecretFile skips files too large to be a secrets file.
	maxSecretFile = 1 << 20
)

// worthMasking tells a value that may be a secret from an ordinary word.
// Placeholders and dev values (password, development, localhost) would get
// masked in every text that uses the word, and the agent would read a secret
// where there is none. A value needs two character classes, or the length of
// a passphrase.
func worthMasking(v string) bool {
	n := utf8.RuneCountInString(v)
	if n >= minPassphrase {
		return true
	}
	if n < minSecret {
		return false
	}
	var lower, upper, digit, other bool
	for _, r := range v {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, c := range []bool{lower, upper, digit, other} {
		if c {
			classes++
		}
	}
	return classes >= 2
}

// Secrets collects the values of the protected files in the project, longest
// first so a value is never partly masked by a shorter one inside it.
func Secrets(set *rules.Set) ([]Secret, error) {
	files, err := rules.Files(set.Root())
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Secret
	add := func(name, value string) {
		if worthMasking(value) && !seen[value] {
			seen[value] = true
			out = append(out, Secret{name, value})
		}
	}
	for _, rel := range files {
		abs := filepath.Join(set.Root(), rel)
		if _, ok := set.Match(abs); !ok {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || info.Size() > maxSecretFile {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		values, err := keys.Values(rel, data)
		if err != nil {
			continue
		}
		for name, list := range values {
			for _, v := range list {
				add(name, v)
				if u, err := url.Parse(v); err == nil && u.User != nil {
					if pw, ok := u.User.Password(); ok {
						add(name, pw)
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].Value) > len(out[j].Value) })
	return out, nil
}

// EnvSecrets collects the values of environment variables whose names look
// like secrets (GITHUB_TOKEN, DB_PASSWORD). Such a value often sits in a file
// no rule protects, such as ~/.zshenv, and the agent inherits it anyway.
func EnvSecrets(environ []string) []Secret {
	var out []Secret
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if ok && worthMasking(value) && rules.SecretName.MatchString(name) {
			out = append(out, Secret{name, value})
		}
	}
	return out
}

// allSecrets merges secret lists, keeping the first name of a repeated value,
// longest value first so a value is never partly masked by a shorter one.
func allSecrets(lists ...[]Secret) []Secret {
	seen := map[string]bool{}
	var out []Secret
	for _, list := range lists {
		for _, s := range list {
			if !seen[s.Value] {
				seen[s.Value] = true
				out = append(out, s)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Value) > len(out[j].Value) })
	return out
}

// Mask replaces every secret value in s with [REDACTED:NAME], then every
// other token of a known format with [REDACTED:KIND]. Known values go first:
// the key name tells the agent more than the kind.
func Mask(s string, secrets []Secret) (string, bool) {
	changed := false
	for _, sec := range secrets {
		var c bool
		s, c = replaceToken(s, sec.Value, "[REDACTED:"+sec.Name+"]")
		changed = changed || c
	}
	s, tokens := maskTokens(s)
	return s, changed || tokens
}

// replaceToken replaces every standalone occurrence of v in s: on a side
// where v ends in a letter or digit, the text next to it must not be one, so
// a value is not cut out of a longer word. A side ending in another
// character, such as the = of base64 padding, has no condition.
func replaceToken(s, v, repl string) (string, bool) {
	if v == "" || !strings.Contains(s, v) {
		return s, false
	}
	first, _ := utf8.DecodeRuneInString(v)
	last, _ := utf8.DecodeLastRuneInString(v)
	var b strings.Builder
	changed := false
	rest := s
	for {
		i := strings.Index(rest, v)
		if i < 0 {
			b.WriteString(rest)
			break
		}
		before, _ := utf8.DecodeLastRuneInString(rest[:i])
		if i == 0 && b.Len() > 0 {
			before, _ = utf8.DecodeLastRuneInString(b.String())
		}
		after, _ := utf8.DecodeRuneInString(rest[i+len(v):])
		standalone := (!wordRune(first) || !wordRune(before)) && (!wordRune(last) || !wordRune(after))
		if !standalone {
			_, size := utf8.DecodeRuneInString(rest[i:])
			b.WriteString(rest[:i+size])
			rest = rest[i+size:]
			continue
		}
		b.WriteString(rest[:i])
		b.WriteString(repl)
		rest = rest[i+len(v):]
		changed = true
	}
	return b.String(), changed
}

// wordRune is a letter or digit; utf8.RuneError, for no neighbour, is not.
func wordRune(r rune) bool {
	return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// MaskValue masks every string inside a decoded JSON value.
func MaskValue(v any, secrets []Secret) (any, bool) {
	switch x := v.(type) {
	case string:
		return Mask(x, secrets)
	case []any:
		changed := false
		out := make([]any, len(x))
		for i, item := range x {
			var c bool
			out[i], c = MaskValue(item, secrets)
			changed = changed || c
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(x))
		for k, item := range x {
			var c bool
			out[k], c = MaskValue(item, secrets)
			changed = changed || c
		}
		return out, changed
	default:
		return v, false
	}
}
