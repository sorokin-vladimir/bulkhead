package secrets

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/keys"
)

const (
	// minCut is the shortest piece of a value worth hiding next to a gap:
	// less gives nothing away and would match ordinary words.
	minCut = 4
	// minCutToken is the length from which the start of a token counts even
	// without a digit in it.
	minCutToken = 12
	// minKeyLine is the shortest full line of a private key.
	minKeyLine = 16
	// kindPrivateKey and kindLooksSecret name what no value is known for.
	kindPrivateKey  = "private-key"
	kindLooksSecret = "looks-secret"
)

var (
	pemBegin  = regexp.MustCompile(pemMark("BEGIN"))
	pemEnd    = regexp.MustCompile(pemMark("END"))
	pemHeader = regexp.MustCompile(`(?m)^(?:Proc-Type|DEK-Info): .*$`)
	keyText   = regexp.MustCompile(`^[A-Za-z0-9+/=\\]+$`)
	digits    = regexp.MustCompile(`^\d+$`)
	// lastToken is the run of characters a token may have, up to the gap.
	lastToken = regexp.MustCompile(`[A-Za-z0-9_.-]+$`)
	firstWord = regexp.MustCompile("^[^\\s\"'`<>()\\[\\]{}|=,;]+")
)

// maskCut hides what is left of a secret on both sides of every gap the host
// cut into s. The piece no longer looks like the whole, so mask misses it.
func (m *masker) maskCut(s string) (string, bool) {
	if m.cut == nil {
		return s, false
	}
	gaps := m.cut.FindAllStringIndex(s, -1)
	if gaps == nil {
		return s, false
	}
	var b strings.Builder
	changed := false
	from := 0
	for i := 0; i <= len(gaps); i++ {
		to := len(s)
		if i < len(gaps) {
			to = gaps[i][0]
		}
		part := s[from:to]
		if i > 0 {
			if n, sec, ok := m.cutEnd(part); ok {
				part, changed = stub(sec.Kind, sec.Name)+part[n:], true
				m.count(sec)
			}
		}
		if i < len(gaps) {
			if n, sec, ok := m.cutStart(part); ok {
				part, changed = part[:n]+stub(sec.Kind, sec.Name), true
				m.count(sec)
			}
			b.WriteString(part)
			b.WriteString(s[gaps[i][0]:gaps[i][1]])
			from = gaps[i][1]
			continue
		}
		b.WriteString(part)
	}
	return b.String(), changed
}

// cutStart finds the start of a secret at the end of part, and where in part
// it begins.
func (m *masker) cutStart(part string) (int, Secret, bool) {
	if all := pemBegin.FindAllStringIndex(part, -1); all != nil {
		last := all[len(all)-1]
		body := pemHeader.ReplaceAllString(part[last[1]:], "")
		if keyLines(strings.Fields(body), false) {
			return last[0], Secret{Kind: kindFormat, Name: kindPrivateKey}, true
		}
	}
	best, found := 0, Secret{}
	for _, sec := range m.all {
		n := overlap(sec.Value, part, func(n int) bool { return standsAlone(part, len(part)-n, len(part)) })
		if n > best {
			best, found = n, sec
		}
	}
	if best > 0 {
		return len(part) - best, found, true
	}
	run := lastToken.FindStringIndex(part)
	if run == nil {
		return 0, Secret{}, false
	}
	x := indexed()
	for at := run[0]; at+1 < len(part); at++ {
		if !x.first[start(part, at)] {
			continue
		}
		for _, f := range x.byFirst[start(part, at)] {
			if f.lead != "" || f.address || m.ignored[f.kind] || !strings.HasPrefix(part[at:], f.text) || !startsWord(part, at, f.weak) {
				continue
			}
			rest := part[at+len(f.text):]
			if len(rest) < minCut || len(rest) < minCutToken && (f.weak || !strings.ContainsAny(rest, "0123456789")) || f.weak && !mixed(rest) {
				continue
			}
			return at, Secret{Kind: kindFormat, Name: f.kind}, true
		}
	}
	return 0, Secret{}, false
}

// cutEnd finds the end of a secret at the start of part, and its length.
func (m *masker) cutEnd(part string) (int, Secret, bool) {
	if end := pemEnd.FindStringIndex(part); end != nil && keyLines(strings.Fields(part[:end[0]]), true) {
		return end[1], Secret{Kind: kindFormat, Name: kindPrivateKey}, true
	}
	best, found := 0, Secret{}
	reversed := reverse(part[:min(len(part), m.longest)])
	for _, sec := range m.all {
		n := overlap(reverse(sec.Value), reversed, func(n int) bool { return standsAlone(part, 0, n) })
		if n > best {
			best, found = n, sec
		}
	}
	if best > 0 {
		return best, found, true
	}
	// The end of a token has nothing to know it by but its look.
	word := firstWord.FindString(part)
	if pieces := keys.Pieces(word); len(pieces) > 0 && strings.HasPrefix(word, pieces[0]) {
		return len(pieces[0]), Secret{Kind: kindFormat, Name: kindLooksSecret, Guess: true}, true
	}
	return 0, Secret{}, false
}

// keyLines tells whether the words next to a mark of a private key are a part
// of the key rather than a sentence about it. The word at the gap may be
// short, and with end also the last one, which ends the key.
func keyLines(words []string, end bool) bool {
	for i, w := range words {
		if digits.MatchString(w) {
			continue // a line number
		}
		short := i == len(words)-1 || end && i == 0
		if !keyText.MatchString(w) || len(w) < minKeyLine && !short {
			return false
		}
	}
	return len(words) > 0
}

// overlap is the length of the longest start of value, but not all of it,
// that text ends with and ok accepts; 0 when there is none of minCut at
// least. It reads both once, however long the value is.
func overlap(value, text string, ok func(n int) bool) int {
	if len(value) <= minCut {
		return 0
	}
	// back[i] is the longest start of value that value[:i+1] also ends with.
	back := make([]int, len(value))
	n := 0
	for i := 1; i < len(value); i++ {
		for n > 0 && value[i] != value[n] {
			n = back[n-1]
		}
		if value[i] == value[n] {
			n++
		}
		back[i] = n
	}
	n = 0
	for i := max(0, len(text)-len(value)+1); i < len(text); i++ {
		for n > 0 && text[i] != value[n] {
			n = back[n-1]
		}
		if text[i] == value[n] {
			n++
		}
	}
	for ; n >= minCut; n = back[n-1] {
		if ok(n) {
			return n
		}
	}
	return 0
}

func reverse(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}
