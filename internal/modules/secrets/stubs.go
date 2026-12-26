package secrets

import (
	"os"
	"regexp"
	"slices"
	"strings"
)

// stubText matches what bulkhead puts in place of a value.
var stubText = regexp.MustCompile(`\[REDACTED:(?:KEY|HOST|FILE|ENV|FORMAT|NAME|ERROR):[^\]\n]*\]`)

// stubs refuses a change that writes a stub into a file which does not have
// it: the agent took it from masked output, and it would replace the real
// value. A file that has the stub on disk, such as documentation of bulkhead,
// may keep it.
func (c Context) stubs(paths, written []string) Decision {
	var found []string
	for _, text := range written {
		found = append(found, stubText.FindAllString(text, -1)...)
	}
	if len(found) == 0 {
		return Decision{}
	}
	var files []string
	for _, p := range paths {
		// A file that cannot be read has no stub to keep.
		data, _ := os.ReadFile(c.abs(p))
		files = append(files, string(data))
	}
	for _, s := range found {
		if !slices.ContainsFunc(files, func(text string) bool { return strings.Contains(text, s) }) {
			return Decision{Deny: true, Rule: ruleStub, Reason: "the new text has a [REDACTED:...] stub, which stands for a value bulkhead hid from you. " +
				"Written into the file, it would replace the real value. Change only the lines around it, or ask the person to make this change"}
		}
	}
	return Decision{}
}
