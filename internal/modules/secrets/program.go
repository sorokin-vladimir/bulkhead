package secrets

import (
	"path"
	"slices"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// goBuilds are the files go build -o and go install write.
func (c Context) goBuilds(args []shell.Arg) []string {
	ops := operands(args)
	if len(ops) == 0 {
		return nil
	}
	var out []string
	for i, a := range args {
		if v, ok := strings.CutPrefix(a.Text, "-o="); ok {
			out = append(out, v, v+"/bulkhead")
		}
		if a.Text == "-o" && i+1 < len(args) {
			out = append(out, args[i+1].Text, args[i+1].Text+"/bulkhead")
		}
	}
	if ops[0] != "install" {
		return out
	}
	dir, ok := c.line.Environment("GOBIN")
	if !ok || dir == "" {
		gopath, ok := c.line.Environment("GOPATH")
		if !ok || gopath == "" {
			gopath = c.Home + "/go"
		}
		dir = gopath + "/bin"
	}
	for _, pkg := range ops[1:] {
		pkg, _, _ = strings.Cut(pkg, "@")
		out = append(out, dir+"/"+path.Base(pkg))
	}
	return out
}

// unlinks denies taking bulkhead away through Homebrew.
func unlinks(args []shell.Arg) Decision {
	ops := operands(args)
	if len(ops) < 2 || !slices.Contains([]string{"uninstall", "remove", "rm", "unlink"}, ops[0]) {
		return Decision{}
	}
	for _, formula := range ops[1:] {
		if path.Base(formula) == "bulkhead" {
			return denyBy(ruleWeakens, "without bulkhead there is no protection, and its hooks refuse every call: ask the person to remove it")
		}
	}
	return Decision{}
}
