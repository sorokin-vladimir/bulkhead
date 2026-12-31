package secrets

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// Kinds of stubs next to the ones a file gives, which the keys package names.
const (
	kindEnv    keys.Kind = "ENV"    // an environment variable
	kindFormat keys.Kind = "FORMAT" // known by its look alone
	kindName   keys.Kind = "NAME"   // known by the name next to it
)

// Secret is a value to mask and where it comes from.
type Secret struct {
	Kind  keys.Kind
	Name  string
	Value string
	// File is the protected file the value is from, if any.
	File string
	// Guess is true when the value only looks like a secret.
	Guess bool
	// Sure is true when the value is a secret by its name or place, and not
	// only one of the values of a protected file.
	Sure bool
}

// stub is what the agent sees in place of a value.
func stub(kind keys.Kind, name string) string {
	return "[REDACTED:" + string(kind) + ":" + name + "]"
}

const (
	// minSecret is the shortest value worth masking: shorter ones (true, 5432)
	// are not secrets, and masking them would garble ordinary output.
	minSecret = 6
	// minPassphrase is the length from which a value of one character class
	// counts too, such as a passphrase of plain words.
	minPassphrase = 16
	// minLine is the shortest line of a longer value masked on its own.
	minLine = 16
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

// Codes for why a protected file gave no values.
const (
	skippedDocs       = "documentation"
	skippedUnreadable = "unreadable"
	skippedTooLarge   = "too-large"
	skippedBinary     = "binary"
	skippedNotAFile   = "not-a-regular-file"
	skippedPublic     = "holds-no-private-key"
	skippedTooMany    = "covers-too-many-files"
)

// docExts are the files read as documentation. A .txt is not one: next to
// secrets it is more likely to hold them.
var docExts = map[string]bool{".md": true, ".markdown": true, ".rst": true, ".adoc": true}

// Secrets collects the values of the protected files, in the project first,
// then outside it: in the home folder and at absolute paths. What a
// document shows is mostly examples, so documents count only with docs, or
// when a rule names the file itself instead of covering it with a glob. trace,
// when not nil, takes a line per file.
func Secrets(set *rules.Set, docs bool, trace *core.Trace) ([]Secret, error) {
	note := func(s core.Source) {
		if trace != nil {
			trace.Sources = append(trace.Sources, s)
		}
	}
	files, unreadable, err := set.Walk(set.Root())
	if err != nil {
		return nil, err
	}
	var out []Secret
	for _, f := range files {
		if _, ok := set.MatchFile(f); ok {
			found, source := fileSecrets(set, f.Rel, f.Abs, docs)
			out = append(out, found...)
			note(source)
		}
	}
	outside, unlisted := set.OutsideFiles()
	for _, root := range set.Elsewhere() {
		// It may be gone by now, unlike the project itself.
		files, hidden, _ := set.Walk(root)
		for _, f := range files {
			if _, ok := set.MatchFile(f); ok && !slices.Contains(outside, f.Abs) {
				outside = append(outside, f.Abs)
			}
		}
		for _, folder := range hidden {
			unreadable = append(unreadable, set.Short(filepath.Join(root, folder)))
		}
	}
	for _, abs := range outside {
		name := set.Short(abs)
		if gnupgPublic(name) {
			note(core.Source{File: name, Skipped: skippedPublic})
			continue
		}
		found, source := fileSecrets(set, name, abs, docs)
		out = append(out, found...)
		note(source)
	}
	for _, folder := range unreadable {
		note(core.Source{File: folder, Skipped: skippedUnreadable})
	}
	for _, pattern := range unlisted {
		note(core.Source{File: pattern, Skipped: skippedTooMany})
	}
	return out, nil
}

// Unmasked lists the protected files whose values should be masked but could
// not be taken, each with the reason, for the person to look at.
func Unmasked(set *rules.Set) ([]string, error) {
	trace := &core.Trace{}
	if _, err := Secrets(set, true, trace); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range trace.Sources {
		switch s.Skipped {
		case skippedUnreadable, skippedTooLarge, skippedNotAFile, skippedTooMany:
			out = append(out, s.File+" ("+strings.ReplaceAll(s.Skipped, "-", " ")+")")
		}
	}
	return out, nil
}

// Guessed lists the protected files of unknown format, where masking goes by
// what looks like a secret, and how many values it took from them. docs is
// the mask_docs setting.
func Guessed(set *rules.Set, docs bool) (files []string, values int, err error) {
	trace := &core.Trace{}
	if _, err := Secrets(set, docs, trace); err != nil {
		return nil, 0, err
	}
	for _, s := range trace.Sources {
		if s.Guess {
			files = append(files, s.File)
			values += s.Values
		}
	}
	return files, values, nil
}

// gnupgPublic is a file of GnuPG that holds no private key: settings, public
// keys and trust, whose key ids show up in every signed commit.
func gnupgPublic(name string) bool {
	return strings.HasPrefix(name, "~/.gnupg/") && !strings.HasPrefix(name, "~/.gnupg/private-keys-v1.d/")
}

// fileSecrets takes the values of one protected file, called name in stubs.
func fileSecrets(set *rules.Set, name, abs string, docs bool) ([]Secret, core.Source) {
	source := core.Source{File: name}
	skip := func(code string) ([]Secret, core.Source) {
		source.Skipped = code
		return nil, source
	}
	if !docs && docExts[strings.ToLower(filepath.Ext(name))] && !set.Named(abs) {
		return skip(skippedDocs)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return skip(skippedUnreadable)
	}
	// Reading a pipe or a socket could wait forever.
	if !info.Mode().IsRegular() {
		return skip(skippedNotAFile)
	}
	if info.Size() > maxSecretFile {
		return skip(skippedTooLarge)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return skip(skippedUnreadable)
	}
	content := keys.Read(name, data)
	source.Format, source.Guess = content.Format.String(), content.Guessed
	if content.Binary {
		return skip(skippedBinary)
	}
	var out []Secret
	for _, v := range content.Values {
		label := v.Name
		if v.Kind == keys.File {
			label = name
		}
		found := forms(v.Text)
		for _, form := range found {
			out = append(out, Secret{Kind: v.Kind, Name: label, Value: form, File: name, Guess: v.Guess, Sure: surelySecret(v)})
		}
		if len(found) > 0 {
			source.Values++
		}
	}
	return out, source
}

// forms are the ways output may show a value: as it is, inside JSON or a URL,
// the password alone when the value is a URL, and a longer value line by
// line. Encodings that hide a value on purpose, such as base64, are not here.
func forms(v string) []string {
	var out []string
	add := func(s string) {
		if worthMasking(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	encoded := func(s string) {
		if !worthMasking(s) {
			return
		}
		add(s)
		add(jsonText(s, false))
		add(jsonText(s, true))
		add(url.QueryEscape(s))
		add(url.PathEscape(s))
		add(url.UserPassword("", s).String()[1:])
	}
	encoded(v)
	encoded(urlPassword(v))
	trimmed := strings.TrimSpace(v)
	add(trimmed)
	if strings.Contains(trimmed, "\n") {
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			// A line without a digit or a letter is most likely plain text.
			if len(line) >= minLine && strings.ContainsFunc(line, unicode.IsLetter) && strings.ContainsFunc(line, unicode.IsDigit) {
				add(line)
			}
		}
	}
	return out
}

func urlPassword(v string) string {
	if !strings.Contains(v, "://") {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || u.User == nil {
		return ""
	}
	pw, _ := u.User.Password()
	return pw
}

// jsonText is s as a JSON string shows it, without the quotes. Encoders differ
// in whether they escape <, > and &.
func jsonText(s string, html bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(html)
	if enc.Encode(s) != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
}

// EnvSecrets collects the values of environment variables whose names look
// like secrets (GITHUB_TOKEN, DB_PASSWORD). Such a value often sits in a file
// no rule protects, such as ~/.zshenv, and the agent inherits it anyway.
func EnvSecrets(environ []string) []Secret {
	var out []Secret
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !rules.SecretName.MatchString(name) {
			continue
		}
		for _, form := range forms(value) {
			out = append(out, Secret{Kind: kindEnv, Name: name, Value: form, Sure: secretName(name)})
		}
	}
	return out
}

// Mask replaces every secret value in s with its stub, then every other token
// of a known format. Known values go first: where one comes from tells the
// agent more than its look. For a value given twice the first source counts.
func Mask(s string, secrets []Secret) (string, bool) {
	return newMasker(secrets).mask(s)
}

// masker finds many values in one pass over a text. Values are looked up by
// their first two bytes, so the cost hardly depends on how many there are.
type masker struct {
	starts [1 << 16]bool
	// byStart holds the values by their first two bytes, longest first.
	byStart map[uint16][]Secret
	// all holds the same values in the order given, longest the length of the
	// longest one.
	all     []Secret
	longest int
	// cut matches the gaps the host cut into the text; nil when it cuts none.
	cut *regexp.Regexp
	// ignored holds the formats the person turned off.
	ignored map[string]bool
	// named turns on hiding what the text around a value gives away, and
	// classes remembers what each name says.
	named   bool
	classes map[string]nameClass
	// replaced, when not nil, counts what mask replaced.
	replaced map[core.Replaced]int
	// seen, when not nil, is told of every replacement.
	seen func(Secret)
}

// count notes one replacement by its kind and source, never by the name of
// the key: a name comes from the content of the file.
func (m *masker) count(s Secret) {
	if m.seen != nil {
		m.seen(s)
	}
	if m.replaced == nil {
		return
	}
	source := s.File
	if source == "" {
		source = s.Name
	}
	m.replaced[core.Replaced{Kind: string(s.Kind), Source: source, Guess: s.Guess}]++
}

// sourceName is a file or variable name as the journal may keep it. One that
// holds a secret value is left out whole: a stub in it would name a key.
func (m *masker) sourceName(name string) string {
	if _, changed := m.mask(name); changed {
		return "(name hidden)"
	}
	return name
}

// report puts the counts into trace.
func (m *masker) report(trace *core.Trace) {
	counts := m.replaced
	m.replaced = nil
	for r, n := range counts {
		r.Source = m.sourceName(r.Source)
		r.Count = n
		trace.Replaced = append(trace.Replaced, r)
	}
	slices.SortFunc(trace.Replaced, func(a, b core.Replaced) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Kind, b.Kind))
	})
	for i := range trace.Sources {
		trace.Sources[i].File = m.sourceName(trace.Sources[i].File)
	}
}

func newMasker(secrets []Secret) *masker {
	m := &masker{byStart: map[uint16][]Secret{}}
	seen := map[string]bool{}
	for _, s := range secrets {
		// No value worth masking is this short.
		if len(s.Value) < 2 || seen[s.Value] {
			continue
		}
		seen[s.Value] = true
		k := start(s.Value, 0)
		m.starts[k] = true
		m.byStart[k] = append(m.byStart[k], s)
		m.all = append(m.all, s)
		m.longest = max(m.longest, len(s.Value))
	}
	for _, list := range m.byStart {
		slices.SortStableFunc(list, func(a, b Secret) int { return len(b.Value) - len(a.Value) })
	}
	return m
}

func start(s string, i int) uint16 { return uint16(s[i])<<8 | uint16(s[i+1]) }

func (m *masker) mask(s string) (string, bool) {
	var b strings.Builder
	done := 0
	// from and to are the span to replace next. Values that overlap make one
	// span, named after the longest, so no rest of one stays.
	from, to := -1, -1
	var best Secret
	flush := func() {
		if from >= 0 {
			b.WriteString(s[done:from])
			b.WriteString(stub(best.Kind, best.Name))
			m.count(best)
			done = to
		}
	}
	for i := 0; i+1 < len(s); i++ {
		k := start(s, i)
		if !m.starts[k] {
			continue
		}
		for _, sec := range m.byStart[k] {
			end := i + len(sec.Value)
			if !strings.HasPrefix(s[i:], sec.Value) || !standsAlone(s, i, end) {
				continue
			}
			if from >= 0 && i < to {
				to = max(to, end)
				if len(sec.Value) > len(best.Value) {
					best = sec
				}
			} else {
				flush()
				from, to, best = i, end, sec
			}
			break
		}
	}
	known := from >= 0
	if known {
		flush()
		b.WriteString(s[done:])
		s = b.String()
	}
	// Before the formats: the start of a private key would otherwise take
	// everything up to the next mark with it.
	s, pieces := m.maskCut(s)
	s, tokens := m.maskTokens(s)
	named := false
	if m.named {
		s, named = m.maskNamed(s)
	}
	return s, known || pieces || tokens || named
}

// standsAlone reports whether s[from:to] is a word of its own: on a side where
// it ends in a letter or digit, the text next to it must not be one, so a
// value is not cut out of a longer word. An escape such as a color code before
// it is no such word. A side ending in another character, such as the = of
// base64 padding, has no condition.
func standsAlone(s string, from, to int) bool {
	first, _ := utf8.DecodeRuneInString(s[from:to])
	last, _ := utf8.DecodeLastRuneInString(s[from:to])
	before, _ := utf8.DecodeLastRuneInString(s[:from])
	after, _ := utf8.DecodeRuneInString(s[to:])
	if wordRune(last) && wordRune(after) {
		return false
	}
	return !wordRune(first) || !wordRune(before) || endsInEscape.MatchString(s[max(0, from-maxEscape):from])
}

// wordRune is a letter or digit; utf8.RuneError, for no neighbour, is not.
func wordRune(r rune) bool {
	return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// ForJournal masks text that is kept on disk. It is stricter than the masking
// of output: a stub names the file and never the key or host, since a name
// comes from the content of the file and may be a secret itself, and every
// piece that looks like a secret is hidden, known or not.
func (m *Module) ForJournal(a core.Action, text string) (string, error) {
	secrets, err := Secrets(m.set, true, nil)
	if err != nil {
		return "", err
	}
	secrets = append(secrets, EnvSecrets(a.Env)...)
	known := newMasker(secrets)
	for i, s := range secrets {
		if s.File != "" {
			secrets[i].Name = known.sourceName(s.File)
		}
	}
	for _, p := range keys.Pieces(text) {
		secrets = append(secrets, Secret{Kind: kindFormat, Name: kindLooksSecret, Value: p, Guess: true})
	}
	out, _ := Mask(text, secrets)
	return out, nil
}

// MaskValue masks every string inside a decoded JSON value.
func MaskValue(v any, secrets []Secret) (any, bool) {
	return newMasker(secrets).value(v)
}

func (m *masker) value(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		return m.mask(x)
	case []any:
		changed := false
		out := make([]any, len(x))
		for i, item := range x {
			var c bool
			out[i], c = m.value(item)
			changed = changed || c
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(x))
		for k, item := range x {
			var c bool
			out[k], c = m.value(item)
			if text, ok := out[k].(string); ok && m.named && m.namedField(x, k, text) {
				out[k], c = stub(kindName, stubName(k)), true
				m.count(Secret{Kind: kindName, Name: "value"})
			}
			changed = changed || c
		}
		return out, changed
	default:
		return v, false
	}
}
