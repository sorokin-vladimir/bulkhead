package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// hookPrograms are the files the hook command runs through, sh and bulkhead,
// each with every place in PATH before it: a file put there would run
// instead. The binary that runs now is among them, wherever it is.
func (e env) hookPrograms() []string {
	var out []string
	add := func(p string) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if e.executable != "" {
		add(e.executable)
		add(resolved(e.executable))
	}
	pathList := ""
	for _, kv := range e.environ {
		if name, value, _ := strings.Cut(kv, "="); name == "PATH" || runtime.GOOS == "windows" && strings.EqualFold(name, "PATH") {
			pathList = value
		}
	}
	for _, name := range []string{"bulkhead", "sh"} {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		for _, dir := range filepath.SplitList(pathList) {
			if !filepath.IsAbs(dir) {
				base := e.sessionDir
				if base == "" {
					base = e.cwd
				}
				dir = filepath.Join(base, dir)
			}
			p := filepath.Join(dir, name)
			add(p)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				add(resolved(p))
				break
			}
		}
	}
	return out
}
