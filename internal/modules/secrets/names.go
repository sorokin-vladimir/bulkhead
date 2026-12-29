package secrets

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// nameClass is how much the name next to a value says about it.
type nameClass int

const (
	// notSecret: the name says nothing, or that the value is no secret.
	notSecret nameClass = iota
	// randomOnly: a key of some kind, as in STRIPE_KEY. The value counts only
	// when it is long and looks random.
	randomOnly
	// likely: a token or a secret. The value must look like one, since the
	// same names stand next to counts, types and references.
	likely
	// password: whatever stands there is the password, unless it is plainly
	// something else.
	password
	// header: Authorization, whose value starts with a scheme.
	header
	// cookies: a list of name=value.
	cookies
)

// wordsOf splits a name such as dbPassword, DB_PASSWORD or db.password into
// lower-case words.
func wordsOf(name string) []string {
	var words []string
	var word []rune
	flush := func() {
		if len(word) > 0 {
			words = append(words, strings.ToLower(string(word)))
			word = nil
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
			continue
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(runes[i-1]) || i+1 < len(runes) && unicode.IsUpper(runes[i-1]) && unicode.IsLower(runes[i+1])):
			flush()
		}
		word = append(word, r)
	}
	flush()
	return words
}

var (
	// tailWords may follow the word that counts, as in DB_PASSWORD_PROD.
	tailWords = set("prod", "production", "staging", "stage", "dev", "live", "old", "new", "current", "previous",
		"base", "base64", "b64", "value", "raw", "plain", "plaintext", "text", "string", "default", "1", "2", "3")
	// harmlessWords make the name speak of something else: a public key, a
	// token that turns pages, a limit.
	harmlessWords = set("public", "pub", "publishable", "foreign", "next", "page", "continuation", "continue", "csrf", "xsrf",
		"min", "max", "num", "count", "cancel", "cancellation", "no", "has", "is",
		"allow", "require", "show", "hide", "enable", "disable", "with", "without", "invalid", "unexpected", "missing", "forgot", "reset", "deny", "write", "read",
		"generate", "render", "forward", "backward", "compiler", "optimization", "first", "second")
	// harmlessKinds do so only right in front of key, token or secret: a
	// primary key names a column, PRIMARY_API_KEY and CACHE_PASSWORD do not.
	harmlessKinds = set("primary", "cursor", "sync", "sort", "partition", "cache", "pull", "tls")
	// keyWords in front of "key" make it a secret one.
	keyWords = set("api", "access", "secret", "private", "auth", "encryption", "signing", "master", "account", "app", "application", "service",
		"shared", "license", "global", "admin", "client", "root", "deploy", "webhook", "storage", "subscription", "integration", "server")
)

func set(words ...string) map[string]bool {
	out := map[string]bool{}
	for _, w := range words {
		out[w] = true
	}
	return out
}

// classify tells what a name says about the value next to it.
func classify(name string) nameClass {
	words := wordsOf(name)
	for len(words) > 1 && tailWords[words[len(words)-1]] {
		words = words[:len(words)-1]
	}
	// The shell keeps the working directory in these.
	if name == "PWD" || name == "OLDPWD" {
		return notSecret
	}
	if len(words) == 0 || slices.ContainsFunc(words, func(w string) bool { return harmlessWords[w] }) {
		return notSecret
	}
	last := words[len(words)-1]
	before := ""
	if len(words) > 1 {
		before = words[len(words)-2]
	}
	if harmlessKinds[before] && (last == "key" || last == "token" || last == "secret") {
		return notSecret
	}
	ends := func(suffixes ...string) bool {
		return slices.ContainsFunc(suffixes, func(s string) bool { return strings.HasSuffix(last, s) })
	}
	switch {
	case ends("password", "passwd", "passphrase", "passcode", "passwort"), last == "pwd", last == "psw", (last == "pass" || last == "pw") && before != "":
		return password
	case last == "authorization":
		return header
	case last == "cookie":
		return cookies
	case ends("token", "secret", "apikey", "secretkey", "accesskey", "privatekey", "accountkey", "authkey"),
		last == "credential", last == "credentials", last == "auth", last == "jwt", last == "pat" && before != "":
		return likely
	case last == "key" && keyWords[before]:
		return likely
	case last == "key" && before != "" && name == strings.ToUpper(name):
		return randomOnly
	}
	return notSecret
}

// couldBeName is a quick look at the end of a name, as nearly every name in
// ordinary output fails it: c are its last two letters.
func couldBeName(a, b byte) bool {
	switch b | 0x20 {
	case 'd': // password, pwd, prod
		return a|0x20 == 'r' || a|0x20 == 'w' || a|0x20 == 'o' || a|0x20 == 'l'
	case 's': // pass, credentials
		return a|0x20 == 's' || a|0x20 == 'l'
	case 'e': // passphrase, passcode, cookie, value, base, live, stage
		return a|0x20 == 's' || a|0x20 == 'd' || a|0x20 == 'i' || a|0x20 == 'u' || a|0x20 == 'v' || a|0x20 == 'g'
	case 't': // secret, jwt, pat, text, default, current, plaintext
		return true
	case 'n': // token, authorization, production, plain
		return a|0x20 == 'e' || a|0x20 == 'o' || a|0x20 == 'i'
	case 'y', 'h', 'l', 'w', 'v', 'g': // key, auth, credential, raw, new, dev, staging, string
		return true
	}
	return b >= '1' && b <= '4' && (a == '_' || a == '-' || a == '6') // DB_PASSWORD_1, TOKEN_BASE64
}

var (
	// plainWords stand where a value would, and are none.
	plainWords = set("true", "false", "null", "nil", "none", "undefined", "required", "optional", "string", "str", "text", "int", "integer", "number",
		"any", "bool", "boolean", "object", "yes", "no", "on", "off", "default", "unset", "empty", "missing", "invalid", "enabled", "disabled",
		"hidden", "redacted", "masked", "sensitive", "omitted", "password", "passwd", "pass", "secret", "token", "example", "changeme", "stdin", "env", "file", "prompt",
		"expired", "revoked", "unknown", "denied", "rejected", "malformed", "failed", "incorrect", "wrong", "mismatch", "accepted", "valid", "found", "needed",
		"must", "cannot", "should", "authentication", "authorization")
	// identifier is what code has in place of a value: a.b, a::b, a->b.
	identifier = regexp.MustCompile(`^[&*!@]?[A-Za-z_][A-Za-z_0-9]*(?:(?:\.|::|->)[A-Za-z_][A-Za-z_0-9]*)+[.;]?$`)
	pathLike   = regexp.MustCompile(`^(?:~|\.{1,2})?/[A-Za-z0-9._/-]*$|^[A-Za-z]:\\`)
	lettersRe  = regexp.MustCompile(`^[A-Za-z]+$`)
	// joined is words joined by - or _, such as the name of an object.
	joined = regexp.MustCompile(`^(?:[A-Za-z]+|[0-9]{1,4}|v[0-9]+)(?:[-_.](?:[A-Za-z]+|[0-9]{1,4}|v[0-9]+))+$`)
)

// valueForm is how a value is written, which tells code from data.
type valueForm int

const (
	bare     valueForm = iota // name=value
	spaced                    // name = value, name: value, --name value
	inQuotes                  // name="value"
)

// notAValue tells what stands in place of any value: a variable, a
// placeholder, a word that means there is none, a stub.
func notAValue(v string) bool {
	if v == "" || strings.Contains(v, "[REDACTED") || strings.Contains(v, "${") || strings.Contains(v, "{{") || strings.Contains(v, "$(") {
		return true
	}
	switch v[0] {
	case '$', '<', '*', '%', '(', '[', '{', '|':
		return true
	}
	return plainWords[strings.ToLower(v)] || standIn(v) || strings.Trim(v, ".*xX-•") == "" || pathLike.MatchString(v) || openly.MatchString(v)
}

// openly is what is no secret whatever its name says: an option, a version,
// an encrypted value of sops, the address of a resource of AWS, a public key.
var openly = regexp.MustCompile(`^(?:--[a-z]|0x[0-9A-Fa-f]{1,8}$|realm=|[a-z][a-z0-9+.-]*://|[~^]?v?[0-9]+(?:\.[0-9]+){1,3}$|ENC\[|arn:aws|AWS4-|pk_|pub-|FLWPUBK|sb_publishable_|phc_|ssh-(?:rsa|ed25519))`)

// nameLike is a name in code or in the environment, not data.
var nameLike = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_ ]{0,40}$`)

// podName tells the name of an object, words and an id joined by dashes, as
// in my-app-7d8f9c4b5d-x2x4p.
func podName(v string) bool {
	if v != strings.ToLower(v) {
		return false
	}
	words := 0
	for _, part := range strings.Split(v, "-") {
		if len(part) > 1 && lettersRe.MatchString(part) {
			words++
		}
	}
	return words >= 2
}

// secretValue tells whether v, next to a name of class c, is a secret.
func secretValue(v string, c nameClass, form valueForm) bool {
	if len(v) < 3 || notAValue(v) {
		return false
	}
	digits := strings.ContainsAny(v, "0123456789")
	letters := strings.ContainsFunc(v, unicode.IsLetter)
	if form != inQuotes && (strings.ContainsAny(v, "()") || identifier.MatchString(v)) {
		return false // password=os.getenv("X"), token=req.token
	}
	// The value is a name itself: user_password, Password, V1Secret. A password
	// such as MyPassword123 still counts.
	if (!digits || c != password || strings.Contains(v, "_")) && nameLike.MatchString(v) && classify(v) != notSecret {
		return false
	}
	// cipher: in "decrypt password: cipher: message authentication failed".
	if form == spaced && strings.HasSuffix(v, ":") {
		return false
	}
	switch c {
	case password:
		switch {
		case !letters && digits && strings.Trim(v, "0123456789") == "":
			return len(v) >= 4 && form != spaced || len(v) >= 6
		case strings.ContainsAny(v, " \t"):
			// Text of a form reads like "Enter your password".
			return digits
		case lettersRe.MatchString(v):
			// password: string, password = value; but also password=hunter.
			return form != spaced && (form == bare || v == strings.ToLower(v) || v != strings.ToUpper(v[:1])+strings.ToLower(v[1:]))
		}
		return true
	case likely, randomOnly:
		if strings.ContainsAny(v, " \t") || strings.Contains(v, "://") || strings.Contains(v, "/aws4_request") || joined.MatchString(v) || podName(v) {
			return false
		}
		if c == randomOnly {
			return len(v) >= 16 && digits && letters && !strings.ContainsAny(v, ":-.,/")
		}
		if digits && letters {
			return len(v) >= 8
		}
		return form == inQuotes && letters && len(v) >= 20 && strings.ToLower(v) != v
	}
	return false
}
