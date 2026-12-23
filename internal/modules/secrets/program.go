package secrets

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// located is the value of $(which NAME) and $(command -v NAME): the file the
// name runs, looked up as the shell does.
func (c Context) located(x *syntax.CmdSubst) (string, bool) {
	if len(x.Stmts) != 1 {
		return "", false
	}
	call, ok := x.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return "", false
	}
	var words []string
	for _, w := range call.Args {
		s, ok := literal(w)
		if !ok {
			return "", false
		}
		words = append(words, s)
	}
	name := words[len(words)-1]
	switch commandName(words[0]) {
	case "which", "whence":
	case "command":
		if words[1] != "-v" {
			return "", false
		}
	case "type":
		if words[1] != "-p" && words[1] != "-P" {
			return "", false
		}
	default:
		return "", false
	}
	if strings.ContainsAny(name, `/\`) {
		return name, true
	}
	pathList, _ := c.environment("PATH")
	for _, dir := range filepath.SplitList(pathList) {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

// environment is a variable of the hook's environment.
func (c Context) environment(name string) (string, bool) {
	for _, kv := range slices.Backward(c.Environ) {
		if n, v, _ := strings.Cut(kv, "="); n == name {
			return v, true
		}
	}
	return "", false
}

// goBuilds are the files go build -o and go install write.
func (c Context) goBuilds(args []arg) []string {
	ops := operands(args)
	if len(ops) == 0 {
		return nil
	}
	var out []string
	for i, a := range args {
		if v, ok := strings.CutPrefix(a.text, "-o="); ok {
			out = append(out, v, v+"/bulkhead")
		}
		if a.text == "-o" && i+1 < len(args) {
			out = append(out, args[i+1].text, args[i+1].text+"/bulkhead")
		}
	}
	if ops[0] != "install" {
		return out
	}
	dir, ok := c.environment("GOBIN")
	if !ok || dir == "" {
		gopath, ok := c.environment("GOPATH")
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
func unlinks(args []arg) Decision {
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
