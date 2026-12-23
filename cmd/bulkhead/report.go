package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/sorokin-vladimir/bulkhead/internal/doctor"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
)

const (
	// lineWidth is the same everywhere, so a report looks alike on a
	// terminal, in a CI log and in a message.
	lineWidth = 80
	// maxListed is how many items of a finding are named.
	maxListed = 5
	// textColumn is where the text starts, after the status and the title.
	textColumn = 22
)

// style is a terminal text style.
type style string

const (
	bold   style = "1"
	green  style = "32"
	yellow style = "33"
	red    style = "31"
)

// paint puts s in a style when on is true.
func paint(on bool, st style, s string) string {
	if !on {
		return s
	}
	return "\x1b[" + string(st) + "m" + s + "\x1b[0m"
}

// wantsColor tells whether output may have color: only a terminal shows it,
// and NO_COLOR (no-color.org) turns it off.
func wantsColor(terminal bool, environ []string) bool {
	value := func(name string) string {
		out := ""
		for _, kv := range environ {
			if n, v, _ := strings.Cut(kv, "="); n == name {
				out = v
			}
		}
		return out
	}
	if !terminal || value("NO_COLOR") != "" || value("TERM") == "dumb" {
		return false
	}
	// The old Windows console prints the codes as they are. The terminals that
	// know them say who they are.
	return runtime.GOOS != "windows" || value("WT_SESSION") != "" || value("TERM") != ""
}

func colorOn() bool { return wantsColor(isTerminal(os.Stdout), os.Environ()) }

// renderFindings is the report of doctor: a block per group, a line per
// finding, and under it what it is about and what to do.
func renderFindings(findings []doctor.Finding, color bool) string {
	var b strings.Builder
	warnings, failures := 0, 0
	for i, f := range findings {
		if i == 0 || findings[i-1].Group != f.Group {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(paint(color, bold, f.Group.String()) + "\n")
		}
		st := green
		switch f.Status {
		case doctor.Warn:
			st = yellow
			warnings++
		case doctor.Fail:
			st = red
			failures++
		}
		status := f.Status.String()
		gap := strings.Repeat(" ", len("warn")-len(status))
		fmt.Fprintf(&b, "  %s%s  %-12s  ", paint(color, st, status), gap, f.Title)
		b.WriteString(strings.Join(findingLines(f), "\n"+strings.Repeat(" ", textColumn)) + "\n")
	}
	fmt.Fprintf(&b, "\n%s, %s\n", host.Count(warnings, "warning"), host.Count(failures, "failure"))
	return b.String()
}

// findingLines is the text of a finding. Only sentences are wrapped: a path
// or a command stays in one piece, to be copied.
func findingLines(f doctor.Finding) []string {
	const width = lineWidth - textColumn
	lines := wrap(f.Summary, width)
	items := f.Items
	if len(items) > maxListed {
		items = append(append([]string(nil), items[:maxListed]...), fmt.Sprintf("and %d more", len(items)-maxListed))
	}
	lines = append(lines, items...)
	const arrow = "-> "
	switch {
	case f.Advice != "":
		advice := f.Advice
		if f.Run != "" {
			advice += ":"
		}
		for i, l := range wrap(advice, width-len(arrow)) {
			if i == 0 {
				lines = append(lines, arrow+l)
			} else {
				lines = append(lines, "   "+l)
			}
		}
		if f.Run != "" {
			lines = append(lines, "   "+f.Run)
		}
	case f.Run != "":
		lines = append(lines, arrow+f.Run)
	}
	return lines
}

// wrap breaks s at spaces into lines of at most width characters. A longer
// word gets a line of its own.
func wrap(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
