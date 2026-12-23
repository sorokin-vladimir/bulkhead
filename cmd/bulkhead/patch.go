package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
)

// patchCommand is a shell command that makes the change c and then runs each
// of after. It holds the difference itself, so a person sees what it does,
// and patch refuses it when the file is another one by then.
func patchCommand(c config.Change, after []string) string {
	first := "patch " + shellQuoted(c.Path)
	if c.Before == "" {
		first = "mkdir -p " + shellQuoted(filepath.Dir(c.Path)) + " && " + first
	}
	first += " <<'EOF'"
	for _, cmd := range after {
		first += " && " + cmd
	}
	return first + "\n" + hunk(c.Before, c.After) + "EOF\n"
}

// shellQuoted is s as one word of a POSIX shell.
func shellQuoted(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+:@%") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hunk is the difference of two texts as one hunk of a unified diff, with up
// to three lines around it.
func hunk(before, after string) string {
	const context = 3
	a, b := splitLines(before), splitLines(after)
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}
	from, rest := max(0, head-context), min(tail, context)
	endA, endB := len(a)-tail+rest, len(b)-tail+rest

	var out strings.Builder
	start := func(n int) int {
		if n == 0 {
			return 0
		}
		return from + 1
	}
	fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", start(endA-from), endA-from, start(endB-from), endB-from)
	write := func(mark string, lines []string) {
		for _, l := range lines {
			out.WriteString(mark + l)
			if !strings.HasSuffix(l, "\n") {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
	}
	write(" ", a[from:head])
	write("-", a[head:len(a)-tail])
	write("+", b[head:len(b)-tail])
	write(" ", a[len(a)-tail:endA])
	return out.String()
}

// splitLines keeps the line breaks.
func splitLines(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
