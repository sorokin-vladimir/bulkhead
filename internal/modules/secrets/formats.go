package secrets

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// format is a kind of secret that its look alone gives away, wherever it
// comes from. The tables are in the formats_*.go files. Next to each format
// stands where it is described: a page of the service, or a set of rules
// under the MIT license that has it (gitleaks, betterleaks, mask-go).
//
// Keys a service means to be public, and keys of its test mode, are left out.
type format struct {
	kind string
	// starts are the literals the secret may start with, two bytes at least.
	starts []string
	// rest is a pattern for what follows the start. Lengths are the least
	// that makes sense, as services lengthen their keys without notice.
	rest string
	// lead is a pattern for what the secret has before starts, for one with
	// its literal in the middle.
	lead string
	// weak is set when ordinary text may look like this. Then it counts only
	// as a word of its own with letters and digits after the start.
	weak bool
	// dotted is set when the letters, digits, - and _ from the start on must
	// end in a dot. It spares the pattern a long text without one.
	dotted bool
	// address is set for a web address that is a secret itself: the start,
	// which names the service, stays readable.
	address bool
}

// Parts of the patterns.
const (
	an   = `[A-Za-z0-9]`
	word = `[A-Za-z0-9_-]`
	hex  = `[0-9a-f]`
	b64  = `[A-Za-z0-9+/]`
	uuid = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`
)

// maxLead is longer than what any format has before its literal.
const maxLead = 80

// unknownFormats are keys of services nobody described here: a word that says
// key, then random text. A dot does not count as a separator, since Go calls
// such as api.NewOptions would match, nor does any other prefix: lock files
// and message ids are full of those.
var unknownFormats = []format{
	{kind: "unknown-key", starts: []string{"key-", "key_", "api-", "api_", "apikey-", "apikey_", "token-", "token_", "secret-", "secret_", "sec-", "sec_",
		"sk_", "pat-", "pat_", "auth-", "auth_", "access-", "access_"}, rest: `(?:(?:key|token|secret|live|prod|production|v[0-9])[_-]){0,2}` + an + `{20,}`, weak: true},
	{kind: "unknown-key", starts: []string{"_sk_", "-sk-", "_key_", "-key-", "_token_", "-token-", "_secret_", "-secret-", "_pat_", "-pat-"},
		lead: `[A-Za-z][A-Za-z0-9]{1,15}`, rest: an + `{20,}`, weak: true},
}

var formats = slices.Concat(aiFormats, cloudFormats, codeFormats, appFormats, unknownFormats)

// formatStart is one literal of a format, with the patterns compiled on first
// use: most calls see no secret at all.
type formatStart struct {
	*format
	text string
	re   func() *regexp.Regexp
	back func() *regexp.Regexp
}

type formatIndex struct {
	// first is by the first two bytes of a literal where its list is in
	// lists, 0 when no literal starts so. The first list is empty.
	first [1 << 16]uint16
	// lists hold the literals that start alike, longest first.
	lists [][]formatStart
}

var indexed = sync.OnceValue(func() *formatIndex {
	x := &formatIndex{lists: make([][]formatStart, 1)}
	for i := range formats {
		f := &formats[i]
		re := sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(?:` + f.rest + `)`) })
		back := sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?:` + f.lead + `)$`) })
		for _, text := range f.starts {
			k := start(text, 0)
			if x.first[k] == 0 {
				x.first[k] = uint16(len(x.lists))
				x.lists = append(x.lists, nil)
			}
			x.lists[x.first[k]] = append(x.lists[x.first[k]], formatStart{f, text, re, back})
		}
	}
	// A format with a name goes before unknown-key, whatever the lengths.
	unknown := func(f formatStart) int {
		if f.kind == "unknown-key" {
			return 1
		}
		return 0
	}
	for _, list := range x.lists {
		slices.SortStableFunc(list, func(a, b formatStart) int {
			return cmp.Or(cmp.Compare(unknown(a), unknown(b)), cmp.Compare(len(b.text), len(a.text)))
		})
	}
	return x
})

// FormatNames lists the names a stub may give a format, each once.
func FormatNames() []string {
	names := []string{kindPrivateKey}
	for _, f := range formats {
		names = append(names, f.kind)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// maskFormats replaces every secret of a known format in s with a stub that
// names the format.
func (m *masker) maskFormats(s string) (string, bool) {
	x := indexed()
	var b strings.Builder
	done := 0
	run := 0 // where the word that i is in ends, once it is looked up
	for i := 0; i+1 < len(s); i++ {
		list := x.first[start(s, i)]
		if list == 0 {
			continue
		}
		for _, f := range x.lists[list] {
			if !strings.HasPrefix(s[i:], f.text) || m.ignored[f.kind] {
				continue
			}
			if f.dotted {
				if run <= i {
					run = i
				}
				for run < len(s) && wordByte(s[run]) {
					run++
				}
				if run == len(s) || s[run] != '.' {
					continue
				}
			}
			from, to, ok := f.find(s, i, done)
			if !ok {
				continue
			}
			b.WriteString(s[done:from])
			b.WriteString(stub(kindFormat, f.kind))
			m.count(Secret{Kind: kindFormat, Name: f.kind})
			done, i = to, to-1
			break
		}
	}
	if done == 0 {
		return s, false
	}
	b.WriteString(s[done:])
	return b.String(), true
}

// find is where the secret is whose literal stands at s[at:]. Nothing before
// s[limit] belongs to it.
func (f formatStart) find(s string, at, limit int) (from, to int, ok bool) {
	from, body := at, at+len(f.text)
	if f.lead == "" && !startsWord(s, from, f.weak) {
		return 0, 0, false
	}
	match := f.re().FindStringIndex(s[body:])
	if match == nil {
		return 0, 0, false
	}
	to = body + match[1]
	// The lead is the slow part, as its pattern has no fixed place to start.
	if f.lead != "" {
		window := s[max(limit, at-maxLead):at]
		lead := f.back().FindStringIndex(window)
		if lead == nil {
			return 0, 0, false
		}
		from = at - (len(window) - lead[0])
		// The end of an escape in front, as in \nacme_key_ or of a color code,
		// is no part of it.
		if from > 0 && s[from-1] == '\\' || s[from] == 'm' && endsInEscape.MatchString(s[max(0, from-maxEscape):from+1]) {
			from++
		}
		if from >= at || !startsWord(s, from, f.weak) {
			return 0, 0, false
		}
	}
	switch {
	case f.weak && (partOfName(s, from, to) || !mixed(s[body:to]) || podName(s[body:to])):
		return 0, 0, false
	// The AWS documentation ends its keys like this.
	case strings.HasSuffix(s[from:to], "EXAMPLE"), standIn(s[body:to]):
		return 0, 0, false
	}
	// A key longer than the ones known so far goes as a whole.
	if to > body && wordByte(s[to-1]) {
		for to < len(s) && wordByte(s[to]) && s[to] != '_' && s[to] != '-' {
			to++
		}
	}
	if f.address {
		from = body
	}
	return from, to, true
}

// startsWord tells whether a secret may begin at s[at:]. A letter or digit
// before it makes it a part of a longer word, so that "task-..." is not taken
// for "sk-...", unless the letter ends an escape. With whole, a - or _ joins
// words too.
func startsWord(s string, at int, whole bool) bool {
	if at == 0 {
		return true
	}
	c := s[at-1]
	if c == '_' || c == '-' {
		return !whole
	}
	return !wordByte(c) || endsInEscape.MatchString(s[max(0, at-maxEscape):at])
}

// partOfName tells whether s[from:to] goes on as a longer word, a path or a
// file name, such as /static/app_0a1b2c.js.
func partOfName(s string, from, to int) bool {
	if from > 0 && (s[from-1] == '/' || s[from-1] == '.') {
		return true
	}
	return to < len(s) && wordByte(s[to]) || to+1 < len(s) && s[to] == '.' && wordByte(s[to+1])
}

func wordByte(c byte) bool {
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// mixed tells whether s has both letters and digits.
func mixed(s string) bool {
	return strings.ContainsAny(s, "0123456789") &&
		strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

var spelledOut = regexp.MustCompile(`^(?:[a-z]+(?:[_-][a-z]+)+|[A-Z]+(?:[_-][A-Z]+)+)$`)

// standIn tells text that stands for a key in documentation, such as
// your-api-key-goes-here or a row of x, from a key.
func standIn(s string) bool {
	return spelledOut.MatchString(s) || len(s) > 4 && strings.Trim(s, s[:1]) == ""
}
