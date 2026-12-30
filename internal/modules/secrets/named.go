package secrets

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// span is a part of a text to hide, and the name to give the stub.
type span struct {
	from, to int
	name     string
}

// maxName is longer than any name of a setting.
const maxName = 80

// maskNamed hides values that the text around them gives away: the name of a
// field, the place in an address, the kind of an object.
func (m *masker) maskNamed(s string) (string, bool) {
	rest := func() []span { return arguments(s, addresses(s, nil)) }
	var spans []span
	if len(s) < 1<<16 {
		spans = append(m.assignments(s, nil), rest()...)
	} else {
		// Long output is read by both at once, as every call waits for this.
		// A panic must reach the caller, which then withholds the output: in
		// a goroutine of its own it would end the hook, and the host would
		// show the output as it is.
		var others []span
		var failed any
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { failed = recover() }()
			others = rest()
		}()
		spans = m.assignments(s, nil)
		<-done
		if failed != nil {
			panic(failed)
		}
		spans = append(spans, others...)
	}
	if strings.Contains(s, "Secret") {
		spans = kubernetes(s, spans)
	}
	if len(spans) == 0 {
		return s, false
	}
	slices.SortStableFunc(spans, func(a, b span) int { return cmp.Compare(a.from, b.from) })
	var b strings.Builder
	done := 0
	for _, x := range spans {
		if x.from < done || strings.Contains(s[x.from:x.to], "[REDACTED:") {
			continue
		}
		b.WriteString(s[done:x.from])
		b.WriteString(stub(kindName, x.name))
		m.count(Secret{Kind: kindName, Name: "value"})
		done = x.to
	}
	if done == 0 {
		return s, false
	}
	b.WriteString(s[done:])
	return b.String(), true
}

// namedField tells whether the text under key in a decoded object is a
// secret: by the key, or as the value of a pair of name and value.
func (m *masker) namedField(object map[string]any, key, text string) bool {
	c := m.class(key)
	if key == "value" {
		name, _ := object["name"].(string)
		c = m.class(name)
	}
	switch c {
	case notSecret, cookies:
		return false
	case header:
		c = likely
		text = text[len(scheme.FindString(text)):]
	}
	return secretValue(text, c, inQuotes)
}

func nameByte(c byte) bool { return wordByte(c) || c == '.' }

// class is classify, looked up: a log repeats the same few names.
func (m *masker) class(name string) nameClass {
	if c, ok := m.classes[name]; ok {
		return c
	}
	if m.classes == nil {
		m.classes = map[string]nameClass{}
	}
	c := classify(name)
	m.classes[name] = c
	return c
}

// separator is what may stand between a name and its value.
var separator = [256]bool{'=': true, ':': true, ' ': true, '"': true, '\'': true, '>': true}

// assignments finds name=value, name: value, "name": "value", --name value
// and the like.
func (m *masker) assignments(s string, spans []span) []span {
	for i := 2; i < len(s); i++ {
		// Nearly every byte of ordinary output ends here: it separates
		// nothing, or stands behind a word that is no telling name. An m may
		// end a color code.
		if !separator[s[i]] || wordByte(s[i-1]) && s[i-1] != 'm' && !couldBeName(s[i-2], s[i-1]) {
			continue
		}
		switch s[i] {
		case '=', ':':
		case ' ', '"', '\'':
			// --name value, "--name", "value"
			if x, ok := m.flag(s, i); ok {
				spans = append(spans, x)
			}
			continue
		case '>':
			// <name>value</name>
			if x, ok := m.element(s, i); ok {
				spans = append(spans, x)
			}
			continue
		default:
			continue
		}
		end := nameEnd(s, i)
		if end < 2 || !couldBeName(s[end-2], s[end-1]) {
			continue
		}
		name := nameAt(s, end)
		c := m.class(name)
		if c == notSecret {
			switch {
			case name == "value" || name == "Value":
				name = pairName(s[max(0, end-300):end])
				c = m.class(name)
			case (name == "pass" || name == "pw") && end < len(s) && (s[end] == '"' || s[end] == '\''):
				c = likely // "pass": "..."; a bare one counts tests
			}
			if c == notSecret {
				continue
			}
		}
		at := i + 1
		begin := end - len(name)
		inside := byte(0) // the quote around the whole of name=value
		if begin > 0 {
			switch s[begin-1] {
			case '/':
				// image: x/access-token:v1, checksum/secret: 0a1b
				if s[i] == ':' {
					continue
				}
			case '{':
				// ${TOKEN:-default} has a value, ${TOKEN:0:8} has none.
				if begin > 1 && s[begin-2] == '$' && s[i] == ':' {
					if at >= len(s) || s[at] != '-' && s[at] != '=' {
						continue
					}
					at++
				}
			case '"', '\'':
				if s[i] == '=' && end == i {
					inside = s[begin-1]
				}
			}
		}
		switch {
		case s[i] == '=' && at < len(s) && (s[at] == '=' || s[at] == '~'):
			i++ // a comparison
			continue
		case s[i] == '=' && wordByte(s[i-1]) && at < len(s) && s[at] == ' ':
			continue // password= user=anna
		case s[i] == ':' && at < len(s) && s[at] == ':':
			i++ // Token::new
			continue
		case s[i] == '=' && (s[i-1] == '!' || s[i-1] == '+' && at < len(s) && s[at] != ' ' && s[at] != '"' && s[at] != '\''):
			continue
		case s[i] == '=' && at < len(s) && s[at] == '>', s[i] == ':' && at < len(s) && s[at] == '=':
			at++
		}
		gap := s[i] == ':' || s[i-1] == ' '
		found, next := valueAt(s, at, name, c, gap)
		if inside != 0 && len(found) == 1 {
			// --env 'DB_PASSWORD=two words'
			rest := s[found[0].to:min(len(s), found[0].to+maxName)]
			if n := strings.IndexByte(rest, inside); n > 0 && rest[0] == ' ' && !strings.ContainsAny(rest[:n], "=:\n") {
				found[0].to += n
				next = found[0].to
			}
		}
		spans = append(spans, found...)
		i = max(i, next-1)
	}
	return spans
}

// nameEnd is where the name before the separator at s[i] ends, with blanks,
// quotes, a bracket and a color code in between skipped.
func nameEnd(s string, i int) int {
	for s[i] == '=' && i > 0 && (s[i-1] == '?' || s[i-1] == '+' || s[i-1] == ':') { // ?=, +=, ::=
		i--
	}
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	if i > 1 && s[i-1] == ']' && (s[i-2] == '"' || s[i-2] == '\'') { // config["name"]
		i--
	}
	if i > 0 && (s[i-1] == '"' || s[i-1] == '\'' || s[i-1] == '`') {
		i--
		for i > 0 && s[i-1] == '\\' {
			i--
		}
	}
	if i > 3 && s[i-1] == 'm' {
		if esc := strings.LastIndexByte(s[max(0, i-8):i], 0x1b); esc >= 0 {
			i = max(0, i-8) + esc
		}
	}
	return i
}

// nameAt is the name that ends at s[end].
func nameAt(s string, end int) string {
	from := end
	for from > 0 && end-from < maxName && nameByte(s[from-1]) {
		from--
	}
	name := s[from:end]
	if from > 0 && len(name) > 1 {
		switch s[from-1] {
		case '\\': // \npassword
			if strings.IndexByte("nrt", name[0]) >= 0 {
				name = name[1:]
			}
		case '[': // the rest of a color code
			if m := strings.IndexByte(name, 'm'); from > 1 && s[from-2] == 0x1b && m >= 0 {
				name = name[m+1:]
			}
		}
	}
	return strings.Trim(name, "-.")
}

// valueAt finds what to hide in the value that starts at s[at:], after
// blanks. The search goes on at next: what was read once is not read again
// for a name inside it, or a long text would take forever.
func valueAt(s string, at int, name string, c nameClass, gap bool) (found []span, next int) {
	for at < len(s) && (s[at] == ' ' || s[at] == '\t') {
		at++
		gap = true
	}
	if at >= len(s) || s[at] == '\n' || s[at] == '\r' {
		return nil, at
	}
	from, to, form := readValue(s, at, gap)
	if to-at >= maxValue {
		return nil, to
	}
	v := s[from:to]
	label := stubName(name)
	switch c {
	case header:
		return headerValue(s, from, form, label), at
	case cookies:
		return cookieValues(s, from)
	}
	if s[at] == '|' || s[at] == '>' {
		// The value is the next line of YAML.
		from = at + 1
		for from < len(s) && (s[from] == '-' || s[from] == '+' || s[from] == '\r') {
			from++
		}
		if from >= len(s) || s[from] != '\n' {
			return nil, at
		}
		for from < len(s) && (s[from] == ' ' || s[from] == '\n') {
			from++
		}
		to = from + lineLen(s[from:])
		if to-from >= 3 && to-from < maxValue && !notAValue(s[from:to]) {
			return []span{{from, to, label}}, to
		}
		return nil, from
	}
	// A type or an anchor of YAML stands in front of the value. Other tags,
	// such as !vault, stand in front of a reference.
	if form == spaced && yamlMark.MatchString(v) {
		if to < len(s) && s[to] == ' ' && (v[0] == '&' || strings.HasPrefix(v, "!!") || v == "!unsafe") {
			return valueAt(s, to, name, c, gap)
		}
		if v[0] == '&' || to < len(s) && s[to] == ' ' {
			return nil, to
		}
	}
	// os.environ["X"], call(
	if to < len(s) && s[to] == '(' || form != inQuotes && strings.HasSuffix(v, "[") || !secretValue(v, c, form) {
		return nil, at
	}
	found = []span{{from, to, label}}
	// Terraform shows a change as "old" -> "new".
	if form == inQuotes && to < len(s) && strings.HasPrefix(s[to+1:], ` -> "`) {
		if from2, to2, _ := readValue(s, to+5, true); secretValue(s[from2:to2], c, form) {
			return append(found, span{from2, to2, label}), to2
		}
	}
	return found, to
}

var yamlMark = regexp.MustCompile(`^[!&]{1,2}[A-Za-z][A-Za-z0-9_/-]*$`)

func lineLen(s string) int {
	if n := strings.IndexAny(s, "\r\n"); n >= 0 {
		return n
	}
	return len(s)
}

// stubName is name as a stub shows it.
func stubName(name string) string {
	if len(name) > 40 {
		name = name[len(name)-40:]
	}
	return strings.Trim(name, "-.")
}

// maxValue is longer than any secret a name gives away.
const maxValue = 8192

// readValue is where the value at s[at:] begins and ends.
func readValue(s string, at int, gap bool) (from, to int, form valueForm) {
	limit := min(len(s), at+maxValue)
	// A quote may be escaped, as in JSON inside JSON; then so is the last one.
	open := at
	for open < limit && s[open] == '\\' {
		open++
	}
	if open < limit && (s[open] == '"' || s[open] == '\'' || s[open] == '`') {
		quote := s[at : open+1]
		from = open + 1
		for i := from; i < limit; i++ {
			switch {
			case s[i] == '\n':
				return from, i, inQuotes
			case strings.HasPrefix(s[i:], quote) && (len(quote) == 1 || s[i-1] != '\\'):
				return from, i, inQuotes
			case s[i] == '\\' && len(quote) == 1:
				i++
			}
		}
		return from, limit, inQuotes
	}
	form = bare
	if gap {
		form = spaced
	}
	to = at
	for to < limit {
		switch c := s[to]; c {
		case ' ', '\t', '\n', '\r', '"', '\'', '`', ',', ';', '<', '>', '|', '}', ']', 0x1b:
			return at, to, form
		case ')':
			if strings.IndexByte(s[at:to], '(') < 0 {
				return at, to, form
			}
		case '&':
			if nextParameter.MatchString(s[to:min(len(s), to+maxName)]) {
				return at, to, form
			}
		case '\\':
			// \n of a string within a string, or an escaped quote.
			if to+1 < len(s) && strings.IndexByte(`nrt"'\u`, s[to+1]) >= 0 {
				return at, to, form
			}
		case 0xe2:
			if strings.HasPrefix(s[to:], "…") {
				return at, to, form
			}
		}
		to++
	}
	return at, to, form
}

var nextParameter = regexp.MustCompile(`^&(?:amp;)?[A-Za-z0-9_.%\[\]-]+=`)

var scheme = regexp.MustCompile(`^(?i:bearer|basic|token|apikey|api-key|apikey-v1|api-token|bot|key|negotiate|ssws|aivenv1|sso-key|genie-?key|splunk|klaviyo-api-key|discogs token=)[ \t]+`)

// headerValue is the credential of an Authorization header.
func headerValue(s string, from int, form valueForm, name string) []span {
	if m := scheme.FindString(s[from:min(len(s), from+40)]); m != "" {
		from += len(m)
		_, to, _ := readValue(s, from, false)
		v := s[from:to]
		switch {
		case len(v) < 6, notAValue(v), strings.Contains(v, "$"):
			return nil
		// Code and words: os.environ[, token=, required
		case strings.HasSuffix(v, "["), identifier.MatchString(v), lettersRe.MatchString(strings.TrimRight(v, "=")) && !userPassword(v):
			return nil
		}
		return []span{{from, to, name}}
	}
	_, to, _ := readValue(s, from, true)
	if secretValue(s[from:to], likely, form) {
		return []span{{from, to, name}}
	}
	return nil
}

// userPassword tells whether v is user:password in base64, as in a Basic
// header. It may have letters only, like a word.
func userPassword(v string) bool {
	text, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	return err == nil && utf8.Valid(text) && bytes.IndexByte(text, ':') >= 0
}

var (
	cookiePair    = regexp.MustCompile(`([A-Za-z0-9_.-]+)=([^;,\s"'\\]+)`)
	sessionCookie = regexp.MustCompile(`(?i)(?:sess|sid$|token|auth|jwt|secret|remember|login|csrftoken)`)
)

// cookieValues are the cookies on the line that keep a person logged in.
func cookieValues(s string, from int) (out []span, next int) {
	line := s[from:min(len(s), from+maxValue)]
	line = line[:lineLen(line)]
	for _, m := range cookiePair.FindAllStringSubmatchIndex(line, -1) {
		name, value := line[m[2]:m[3]], line[m[4]:m[5]]
		if sessionCookie.MatchString(name) && len(value) >= 12 && mixed(value) && !notAValue(value) {
			out = append(out, span{from + m[4], from + m[5], stubName(name)})
		}
	}
	return out, from + len(line)
}

var pairedName = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])(?:name|key)\\?["']?\s*[:=]\s*\\?["']?([A-Za-z0-9_.-]+)\\?["']?\s*,?(?:[ \t]+#[^\n]*)?(?:\\n|\s)*[{"'\\-]*\s*$`)

// pairName is NAME of a pair such as {"name": "NAME", "value": and of the
// same in YAML; before ends where the name of the second field does.
func pairName(before string) string {
	before = strings.TrimSuffix(strings.TrimSuffix(before, "value"), "Value")
	if m := pairedName.FindStringSubmatch(before); m != nil {
		return m[1]
	}
	return ""
}

// flag finds the value of --name value; s[i] ends the name.
func (m *masker) flag(s string, i int) (span, bool) {
	if i < 4 || !couldBeName(s[i-2], s[i-1]) || !wordByte(s[i-1]) {
		return span{}, false
	}
	from := i
	for from > 0 && i-from < maxName && nameByte(s[from-1]) {
		from--
	}
	// getenv("NAME", "default")
	call := s[i] != ' ' && from > 1 && s[from-1] == s[i] && s[from-2] == '('
	if !call && !strings.HasPrefix(s[from:], "--") && !strings.HasPrefix(s[from:], "-pass") {
		return span{}, false
	}
	name := strings.Trim(s[from:i], "-")
	c := m.class(name)
	if c != password && c != likely {
		return span{}, false
	}
	at := i + 1
	if s[i] != ' ' { // "--name", "value"
		for at < len(s) && (s[at] == ' ' || s[at] == ',' || s[at] == '\n') {
			at++
		}
		if at >= len(s) || s[at] != s[i] {
			return span{}, false
		}
	}
	if at >= len(s) || s[at] == '-' {
		return span{}, false
	}
	x, _ := valueAt(s, at, name, c, true)
	if x == nil {
		return span{}, false
	}
	// {"flag": "--password", "user": ...}: what follows is another name.
	if end := x[0].to; s[i] != ' ' && end+1 < len(s) && s[end+1] == ':' {
		return span{}, false
	}
	return x[0], true
}

// element finds the text of <name>value</; s[i] ends the tag.
func (m *masker) element(s string, i int) (span, bool) {
	if i < 4 || !couldBeName(s[i-2], s[i-1]) || !wordByte(s[i-1]) {
		return span{}, false
	}
	from := i
	for from > 0 && i-from < maxName && nameByte(s[from-1]) {
		from--
	}
	if from == 0 || s[from-1] != '<' && s[from-1] != ':' {
		return span{}, false
	}
	n := strings.IndexByte(s[i+1:min(len(s), i+1+maxValue)], '<')
	if n < 0 || !strings.HasPrefix(s[i+1+n:], "</") {
		return span{}, false
	}
	name := s[from:i]
	if c := m.class(name); c != password && c != likely || !secretValue(s[i+1:i+1+n], c, bare) {
		return span{}, false
	}
	return span{i + 1, i + 1 + n, stubName(name)}, true
}

// addresses finds the password, or the lone token, of scheme://user:password@
// and what signs an address.
func addresses(s string, spans []span) []span {
	// The address starts at the last :// in front of the @. Each start is
	// read once: text full of @ would take seconds otherwise.
	marks := [...]string{"://", `:\/\/`}
	starts := [len(marks)]int{-1, -1}
	for at := 0; ; {
		n := strings.IndexByte(s[at:], '@')
		if n < 0 {
			break
		}
		before := at
		at += n + 1
		for i, mark := range marks {
			if n := strings.LastIndex(s[before:at], mark); n >= 0 {
				starts[i] = before + n + len(mark)
			}
			if starts[i] < 0 || at-starts[i] > maxUserInfo {
				continue
			}
			if x, ok := userInfo(s, starts[i]); ok {
				spans = append(spans, x)
			}
			starts[i] = -1
		}
	}
	if strings.Contains(s, "ig=") || strings.Contains(s, "ignature=") {
		for _, m := range signature.FindAllStringSubmatchIndex(s, -1) {
			spans = append(spans, span{m[2], m[3], "url-signature"})
		}
	}
	return spans
}

// userInfo finds the secret in the user:password of an address whose host
// part starts at s[at:].
func userInfo(s string, at int) (span, bool) {
	host := s[at:min(len(s), at+maxUserInfo)]
	if next := strings.Index(host, "://"); next >= 0 {
		host = host[:next] // another address
	}
	if end := strings.IndexAny(host, " \t\r\n\"'`<>?#,\\"); end >= 0 {
		host = host[:end]
	}
	// The host ends at the first slash, unless the password has one.
	if end := strings.IndexByte(host, '/'); end >= 0 && (strings.IndexByte(host[:end], '@') >= 0 || !slashInPassword(host, end)) {
		host = host[:end]
	}
	sign := strings.LastIndexByte(host, '@')
	if sign < 1 || strings.Contains(host[:sign], "[REDACTED") || strings.HasPrefix(host[sign:], "@sha256:") {
		return span{}, false
	}
	user, secret, two := strings.Cut(host[:sign], ":")
	switch {
	case !two:
		return span{at, at + sign, "url-token"}, len(user) >= 20 && mixed(user) && !joined.MatchString(user) && !podName(user)
	case len(secret) < 3 || notAValue(secret) || user != "" && user[0] == '[' || strings.HasSuffix(user, "mailto") || portThenMore.MatchString(secret):
		return span{}, false
	}
	return span{at + len(user) + 1, at + sign, "url-password"}, true
}

// slashInPassword tells whether the first slash of an address, at s[slash],
// belongs to a password. It does not after a port, nor after a host, as in
// git+ssh://example.com:team/tool@v2, and words alone are taken for a path.
func slashInPassword(s string, slash int) bool {
	user, port, _ := strings.Cut(s[:slash], ":")
	if strings.Contains(user, ".") || strings.Trim(port, "0123456789") == "" || strings.EqualFold(port, "port") {
		return false
	}
	sign := strings.LastIndexByte(s, '@')
	return sign > slash && mixed(s[len(user)+1:sign])
}

// maxUserInfo is longer than any user:password@ of an address.
const maxUserInfo = 1024

// portThenMore is a port with other text up to some later @, as in
// http://localhost:8080;a@example.com.
var portThenMore = regexp.MustCompile(`^[0-9]{2,5}[;)\]]`)

var signature = regexp.MustCompile(`[?&;](?:sig|(?:X-Amz-|X-Goog-)?Signature)=([A-Za-z0-9%/+_=~-]{20,})`)

var commandSecrets = []struct {
	hint string
	re   *regexp.Regexp
}{
	{"curl", regexp.MustCompile(`\bcurl\b[^\n|;&]*?\s(?:-u|--user)[= ]?\s*["']?[^\s:"'<]*:([^\s"']{3,})`)},
	{"mysql", regexp.MustCompile(`\bmysql(?:dump|admin|sh)?\b[^\n|;&]*?\s-p([^\s"']{3,})`)},
	{"sshpass", regexp.MustCompile(`\bsshpass\s+-p\s*["']?([^\s"']{3,})`)},
	{" login ", regexp.MustCompile(`\b(?:docker|podman|helm|oras|crane|nerdctl|az)\b[^\n|;&]*?\slogin\b[^\n|;&]*?\s-p[= ]?\s*["']?([^\s"']{3,})`)},
	{"machine ", regexp.MustCompile(`\bmachine\s+\S+\s+(?:login\s+\S+\s+)?password\s+(\S{3,})`)},
	{"redis-cli", regexp.MustCompile(`\bredis-cli\b[^\n|;&]*?\s-a\s+["']?([^\s"']{3,})`)},
	{"IDENTIFIED", regexp.MustCompile(`\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+["']([^"'\n]{3,})["']`)},
	{"PASSWORD", regexp.MustCompile(`\bPASSWORD\s+'([^'\n]{3,})'`)},
	{"create secret ", regexp.MustCompile(`--from-literal[= ]["']?[^\s="']+=([^\s"']{3,})`)},
	{"requirepass", regexp.MustCompile(`\brequirepass\s+["']?([^\s"']{3,})`)},
	{"aws configure set", regexp.MustCompile(`\baws configure set \S*(?:secret_access_key|session_token)\s+["']?([^\s"']{16,})`)},
	{"Secret Access Key", regexp.MustCompile(`Secret Access Key\s+([A-Za-z0-9/+]{40})`)},
	{"password is ", regexp.MustCompile(`(?im)\bpassword is:?[ \t]+["'\x60]?([^\s"'\x60]*[0-9][^\s"'\x60]*[^\s"'\x60.!])["'\x60.!]*$`)},
	{"пароль", regexp.MustCompile(`(?i)пароль\s*[:=]\s*["']?([^\s"',;]{4,})`)},
	{"Пароль", regexp.MustCompile(`(?i)пароль\s*[:=]\s*["']?([^\s"',;]{4,})`)},
	{"密码", regexp.MustCompile(`密码\s*[:=：]\s*["']?([^\s"',;，。]{4,})`)},
	{"口令", regexp.MustCompile(`口令\s*[:=：]\s*["']?([^\s"',;，。]{4,})`)},
	{"パスワード", regexp.MustCompile(`パスワード\s*[:=：]\s*["']?([^\s"',;、。]{4,})`)},
}

// hintStarts is by two bytes the first of commandSecrets whose hint starts
// with them, counted from 1.
var hintStarts = sync.OnceValue(func() *[1 << 16]uint8 {
	var out [1 << 16]uint8
	for j := len(commandSecrets) - 1; j >= 0; j-- {
		out[start(commandSecrets[j].hint, 0)] = uint8(j + 1)
	}
	return &out
})

// arguments finds passwords that commands take without a telling name.
func arguments(s string, spans []span) []span {
	// One pass finds which hints there are: a search for each costs more.
	starts := hintStarts()
	var there [32]bool
	for i := 0; i+1 < len(s); i++ {
		if c := starts[start(s, i)]; c != 0 {
			for j := int(c) - 1; j < len(commandSecrets); j++ {
				if !there[j] && strings.HasPrefix(s[i:], commandSecrets[j].hint) {
					there[j] = true
				}
			}
		}
	}
	for j, c := range commandSecrets {
		if !there[j] {
			continue
		}
		for _, m := range c.re.FindAllStringSubmatchIndex(s, -1) {
			if !notAValue(s[m[2]:m[3]]) {
				spans = append(spans, span{m[2], m[3], "password"})
			}
		}
	}
	return spans
}

var (
	secretKind = regexp.MustCompile(`(?m)^[ \t]*(?:- )?kind:[ \t]*["']?Secret["']?[ \t]*(?:#.*)?\r?$`)
	dataField  = regexp.MustCompile(`^([ \t]*(?:- )?)(?:data|stringData):[ \t]*\r?$`)
	yamlField  = regexp.MustCompile(`^([ \t]*)([^\s:#][^:]*):[ \t]*(.*?)[ \t]*\r?$`)
)

// kubernetes finds every value of a Secret, whatever its key.
func kubernetes(s string, spans []span) []span {
	if secretKind.MatchString(s) {
		spans = yamlSecrets(s, spans)
	}
	if strings.Contains(s, `"kind"`) && (strings.Contains(s, `"Secret"`) || strings.Contains(s, `"SecretList"`)) {
		var doc any
		if json.Unmarshal([]byte(s), &doc) == nil {
			seen := map[string]bool{}
			for _, pair := range secretData(doc, false, nil) {
				name, v := pair[0], pair[1]
				if seen[v] {
					continue
				}
				seen[v] = true
				// The annotation of kubectl apply repeats the values.
				for at := 0; len(v) >= 3; {
					n := strings.Index(s[at:], v)
					if n < 0 {
						break
					}
					spans = append(spans, span{at + n, at + n + len(v), stubName(name)})
					at += n + len(v)
				}
			}
		}
	}
	return spans
}

type line struct {
	from, to int
	indent   int
}

func yamlSecrets(s string, spans []span) []span {
	var lines []line
	for at := 0; at < len(s); {
		n := lineLen(s[at:])
		text := s[at : at+n]
		indent := len(text) - len(strings.TrimLeft(text, " \t"))
		// The first field of a list item stands behind its dash.
		if strings.HasPrefix(text[indent:], "- ") {
			indent += 2
		}
		if strings.TrimSpace(text) == "" {
			indent = -1
		}
		lines = append(lines, line{at, at + n, indent})
		at += n
		if at < len(s) && s[at] == '\r' {
			at++
		}
		if at < len(s) && s[at] == '\n' {
			at++
		}
	}
	text := func(i int) string { return s[lines[i].from:lines[i].to] }
	for i := range lines {
		if !dataField.MatchString(text(i)) || !besideSecretKind(lines, text, i) {
			continue
		}
		field, name := -1, ""
		for j := i + 1; j < len(lines); j++ {
			if lines[j].indent < 0 {
				continue
			}
			if lines[j].indent <= lines[i].indent {
				break
			}
			if field < 0 {
				field = lines[j].indent
			}
			at, value := lines[j].from+lines[j].indent, ""
			if lines[j].indent == field {
				m := yamlField.FindStringSubmatchIndex(text(j))
				if m == nil {
					continue
				}
				name = text(j)[m[4]:m[5]]
				at, value = lines[j].from+m[6], text(j)[m[6]:m[7]]
			} else {
				value = s[at:lines[j].to] // a line of a block
			}
			trimmed := strings.Trim(value, `"'`)
			if len(trimmed) >= 3 && trimmed != "null" && !strings.HasPrefix(trimmed, "|") && !strings.HasPrefix(trimmed, ">") && !strings.Contains(trimmed, "[REDACTED") {
				from := at + strings.Index(value, trimmed)
				spans = append(spans, span{from, from + len(trimmed), stubName(strings.Trim(name, `"'`))})
			}
		}
	}
	return spans
}

// besideSecretKind tells whether the object that has the field at line i says
// kind: Secret, above or below it.
func besideSecretKind(lines []line, text func(int) string, i int) bool {
	dash := func(j int) bool { return strings.HasPrefix(strings.TrimLeft(text(j), " \t"), "- ") }
	for _, step := range []int{-1, 1} {
		if step < 0 && dash(i) {
			continue // the item starts here
		}
		for j := i + step; j >= 0 && j < len(lines) && max(i-j, j-i) < maxObjectLines; j += step {
			if lines[j].indent < 0 || lines[j].indent > lines[i].indent {
				continue
			}
			if lines[j].indent < lines[i].indent || strings.HasPrefix(text(j), "---") || step > 0 && dash(j) {
				break
			}
			if strings.Contains(text(j), "Secret") && secretKind.MatchString(text(j)) {
				return true
			}
			if dash(j) {
				break // the first line of this item
			}
		}
	}
	return false
}

// maxObjectLines is how far apart the kind and the data of an object may be.
const maxObjectLines = 2000

// secretData collects the values of every Secret in a decoded document.
// The items of a SecretList do not say their kind.
func secretData(v any, inList bool, out [][2]string) [][2]string {
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			out = secretData(item, inList, out)
		}
	case map[string]any:
		if x["kind"] == "Secret" || inList {
			for _, field := range []string{"data", "stringData"} {
				data, _ := x[field].(map[string]any)
				for k, value := range data {
					if text, ok := value.(string); ok {
						out = append(out, [2]string{k, text})
					}
				}
			}
		}
		for _, item := range x {
			out = secretData(item, x["kind"] == "SecretList", out)
		}
	}
	return out
}
