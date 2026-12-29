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
	return first + "\n" + unified(c.Before, c.After) + "EOF\n"
}

// shellQuoted is s as one word of a POSIX shell.
func shellQuoted(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+:@%") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// diffLine is a line of a diff: kept (' '), taken out ('-') or put in ('+').
type diffLine struct {
	mark byte
	text string
}

// unified is the difference of two texts as the hunks of a unified diff, with
// up to three lines around each change. Lines further away are not shown:
// they are the person's, and the agent may read the output.
func unified(before, after string) string {
	const context = 3
	lines := diffLines(splitLines(before), splitLines(after))
	near := make([]bool, len(lines))
	for i, l := range lines {
		if l.mark != ' ' {
			for j := max(0, i-context); j <= min(len(lines)-1, i+context); j++ {
				near[j] = true
			}
		}
	}
	var out strings.Builder
	// The lines of both texts before the current one.
	inA, inB := 0, 0
	for i := 0; i < len(lines); {
		if !near[i] {
			inA, inB, i = inA+1, inB+1, i+1
			continue
		}
		var body strings.Builder
		countA, countB := 0, 0
		for ; i < len(lines) && near[i]; i++ {
			l := lines[i]
			if l.mark != '+' {
				countA++
			}
			if l.mark != '-' {
				countB++
			}
			body.WriteString(string(l.mark) + l.text)
			if !strings.HasSuffix(l.text, "\n") {
				body.WriteString("\n\\ No newline at end of file\n")
			}
		}
		start := func(before, count int) int {
			if count == 0 {
				return before
			}
			return before + 1
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n%s", start(inA, countA), countA, start(inB, countB), countB, body.String())
		inA, inB = inA+countA, inB+countB
	}
	return out.String()
}

// diffLines turns a into b through their longest common subsequence. The
// files are settings, so its square of time and memory is small.
func diffLines(a, b []string) []diffLine {
	// common[i][j] is the length of the one of a[i:] and b[j:].
	common := make([][]int, len(a)+1)
	for i := range common {
		common[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	var out []diffLine
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, diffLine{' ', a[i]})
			i, j = i+1, j+1
		case j == len(b) || i < len(a) && common[i+1][j] >= common[i][j+1]:
			out = append(out, diffLine{'-', a[i]})
			i++
		default:
			out = append(out, diffLine{'+', b[j]})
			j++
		}
	}
	return out
}

// splitLines keeps the line breaks.
func splitLines(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
