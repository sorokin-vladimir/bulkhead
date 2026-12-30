package claude

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// Claude Code starts every command of the agent with a snapshot of the
// person's shell, aliases included. The snapshot is a file of its own, whose
// form may change: without one, or without aliases in it, there are none.

// snapshotGlob matches the snapshots in the folder of Claude Code.
const snapshotGlob = "shell-snapshots/snapshot-*.sh"

// aliasSection is the line in front of the aliases.
const aliasSection = "\n# Aliases\n"

// Aliases implements host.Adapter. The snapshot is read at the first question.
func (Adapter) Aliases(home string, environ []string) host.Aliases {
	// The section with the line break in front, or nothing.
	text := sync.OnceValue(func() string {
		_, after, ok := strings.Cut(newestSnapshot(home, environ), aliasSection)
		if !ok {
			return ""
		}
		return "\n" + after
	})
	find := func(name string) (string, bool) {
		if name == "" || strings.ContainsAny(name, "/\n= ") {
			return "", false
		}
		// zsh writes "alias -- gp='git push'", bash leaves out the dashes for
		// most names.
		for _, start := range []string{"\nalias -- ", "\nalias "} {
			if _, after, ok := strings.Cut(text(), start+name+"="); ok {
				line, _, _ := strings.Cut(after, "\n")
				return unquote(line)
			}
		}
		return "", false
	}
	return host.Aliases{Find: find, Readable: func() bool { return text() != "" }}
}

// newestSnapshot is the text of the snapshot written last. Which one belongs
// to the session is not told, and they differ only when the person's shell
// settings have changed in between.
func newestSnapshot(home string, environ []string) string {
	dir := variable(environ, "CLAUDE_CONFIG_DIR")
	if dir == "" {
		dir = filepath.Join(home, ".claude")
	}
	files, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(snapshotGlob)))
	newest, at := "", int64(0)
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.ModTime().UnixNano() > at {
			newest, at = f, info.ModTime().UnixNano()
		}
	}
	if newest == "" {
		return ""
	}
	data, _ := os.ReadFile(newest)
	return string(data)
}

// unquote is the value of one shell word.
func unquote(word string) (string, bool) {
	file, err := syntax.NewParser().Parse(strings.NewReader("x "+word), "")
	if err != nil || len(file.Stmts) != 1 {
		return "", false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 2 {
		return "", false
	}
	return shell.Literal(call.Args[1])
}
