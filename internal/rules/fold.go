package rules

import (
	"runtime"
	"strings"
	"unicode"
)

// FoldsCase is true where the file system usually opens a file under any
// letter case of its name. A volume may be set up otherwise; there a rule
// covers more than it says.
const FoldsCase = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

// Fold brings names the file system takes for one to one form.
func Fold(s string) string {
	if !FoldsCase {
		return s
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x80 || c >= 'A' && c <= 'Z' {
			return strings.Map(foldRune, s)
		}
	}
	return s
}

// foldRune picks one letter of those that differ in case alone. Lowering is
// not enough: the long s and the Kelvin sign have s and k for a capital.
func foldRune(r rune) rune {
	if r < 0x80 {
		return unicode.ToLower(r)
	}
	least := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		least = min(least, next)
	}
	return unicode.ToLower(least)
}
