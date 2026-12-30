// Package secrets decides what an agent's tool call may do and masks secret
// values in what it returns. The decisions are heuristics on top of the
// hosts' own read bans: they catch the reads those bans miss without a
// sandbox (nested shells, interpreters, environment dumps).
package secrets

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/sorokin-vladimir/bulkhead/internal/rules"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// Context is where a command runs and which rules apply.
type Context struct {
	Cwd  string
	Home string
	Set  *rules.Set
	// Environ is the environment the agent runs in, as KEY=VALUE; the hook
	// inherits it from the host.
	Environ []string

	// line is the command line as far as it is judged.
	line shell.Line
	// notes is set while a command line is judged.
	notes *notes
	// sent is set for a secret manager whose output only curl sees.
	sent bool
	// naming is set for an echo that writes into an ignore list.
	naming bool
}

// Decision is the module's own verdict on one tool call; Module turns it
// into a core.Decision. Rule is the config pattern behind a denial, if any.
type Decision struct {
	Deny   bool
	Rule   string
	Reason string
}

// declaration denies export, declare and typeset when they only print:
// no assignments, at most -p or -x.
func declaration(x *syntax.DeclClause) Decision {
	if x.Variant == nil || (x.Variant.Value != "export" && x.Variant.Value != "declare" && x.Variant.Value != "typeset") {
		return Decision{}
	}
	for _, a := range x.Args {
		if !a.Naked {
			return Decision{}
		}
		text := ""
		if a.Value != nil {
			text, _ = shell.Literal(a.Value)
		} else if a.Name != nil {
			text = a.Name.Value
		}
		if text != "-p" && text != "-x" {
			return Decision{}
		}
	}
	return deny(x.Variant.Value + " prints every exported variable, secrets included")
}

// Commands that only look at a file's name or metadata, never its content.
var metaOnly = map[string]bool{
	"ls": true, "stat": true, "test": true, "[": true, "[[": true, "du": true,
	"realpath": true, "readlink": true, "basename": true, "dirname": true,
	"rm": true, "touch": true, "chmod": true, "bulkhead": true,
}

var (
	interpreter = regexp.MustCompile(`^(python[0-9.]*|node|nodejs|ruby|perl|php|deno|bun)$`)
	codeFlags   = map[string]bool{"-c": true, "-e": true, "-E": true, "-r": true, "--eval": true, "-p": true}
	globMeta    = regexp.MustCompile(`[*?\[]`)
	// The files where Linux shows the variables a process started with.
	procEnvironment = regexp.MustCompile(`^/proc/[^/]+(?:/task/[^/]+)?/environ$`)
	quotedInCode    = regexp.MustCompile("[\"'`]([^\"'`\\s]+)[\"'`]")
	envInCode       = regexp.MustCompile(`(?:environ|getenv|process\.env|ENV)\W{0,3}["']?([A-Za-z_][A-Za-z0-9_]*)`)
)

// secretManagers are commands that print a stored secret; each entry is the
// command name and the first words that select the printing subcommand. An
// option at the end must be there too, in any place.
var secretManagers = [][]string{
	{"op", "read"}, {"op", "item", "get"},
	{"gh", "auth", "token"},
	{"aws", "secretsmanager", "get-secret-value"},
	{"aws", "ssm", "get-parameter", "--with-decryption"},
	{"aws", "ssm", "get-parameters", "--with-decryption"},
	{"aws", "ssm", "get-parameters-by-path", "--with-decryption"},
	{"gcloud", "secrets", "versions", "access"},
	{"gcloud", "auth", "print-access-token"}, {"gcloud", "auth", "print-identity-token"},
	{"gcloud", "auth", "application-default", "print-access-token"},
	{"vault", "kv", "get"}, {"vault", "read"},
	{"doppler", "secrets"}, {"pass", "show"}, {"heroku", "config"},
	{"bw", "get"}, {"lpass", "show"},
}

// run judges one command, apart from the commands inside it.
func (c Context) run(call shell.Call) Decision {
	name, rest := call.Name, call.Args
	switch {
	case name == "env":
		return deny("env prints every environment variable, secrets included")
	case name == "ps" && printsEnvironment(rest):
		return deny("ps prints the environment of processes, secrets included")
	case name == "printenv":
		names := skipOptions(rest, false)
		if len(names) == 0 {
			return deny("printenv prints every environment variable, secrets included")
		}
		for _, a := range names {
			if rules.SecretName.MatchString(a.Text) {
				return deny(fmt.Sprintf("printenv %s prints a secret", c.show(a.Text)))
			}
		}
	case name == "set" && len(rest) == 0:
		return deny("set prints every shell variable, secrets included")
	case prints(name):
		for _, v := range call.Vars {
			if rules.SecretName.MatchString(v) {
				return deny(fmt.Sprintf("%s $%s prints a secret", name, v))
			}
		}
	case interpreter.MatchString(name):
		for i := range rest {
			if src, ok := program(rest, i); ok {
				if d := c.code(src.Text + src.Partial); d.Deny {
					return d
				}
			}
		}
	}

	if d := secretManager(name, rest); d.Deny && !c.sent {
		return d
	}
	if d := c.writes(name, rest); d.Deny {
		return d
	}
	if metaOnly[name] || c.naming && prints(name) || name == "git" && showsNames(rest) {
		return Decision{}
	}
	strict := takesCommand(name, rest)
	printer := prints(name)
	pattern := patternAt(name, rest)
	for i, a := range rest {
		text := a.Text
		switch {
		case i == pattern:
			// It is looked for, not opened.
			continue
		case printer && a.Expanded:
			// It prints the path in the variable, not the file.
			continue
		case !a.Lit && partialPath(a.Partial):
			text = a.Partial
		case !a.Lit:
			continue
		}
		for _, cand := range c.candidates(text, name) {
			if !strict && c.freeText(cand) {
				continue
			}
			if d := c.path(cand); d.Deny {
				// Git reads history, where a folder missing here may exist.
				if name != "git" && c.onlyWord(cand, d) || cloudCLIs[name] && bareWord(cand) && selects(rest, []string{cand}) {
					continue
				}
				return d
			}
		}
	}
	return Decision{}
}

// code checks a program passed to an interpreter for protected paths in its
// string literals and for reads of secret-looking environment variables.
func (c Context) code(src string) Decision {
	for _, m := range quotedInCode.FindAllStringSubmatch(src, -1) {
		if d := c.path(m[1]); d.Deny && !c.onlyWord(m[1], d) {
			return d
		}
		// Reads and writes look alike in a program: any mention counts.
		if d := c.writePath(m[1], false); d.Deny {
			return d
		}
	}
	for _, m := range envInCode.FindAllStringSubmatch(src, -1) {
		if rules.SecretName.MatchString(m[1]) {
			return deny(fmt.Sprintf("the program reads the secret variable %s", c.show(m[1])))
		}
	}
	return Decision{}
}

func secretManager(name string, rest []shell.Arg) Decision {
	for _, entry := range secretManagers {
		words := entry[1:]
		if option := words[len(words)-1]; strings.HasPrefix(option, "-") {
			if !slices.ContainsFunc(rest, func(a shell.Arg) bool { return a.Text == option }) {
				continue
			}
			words = words[:len(words)-1]
		}
		if name == entry[0] && selects(rest, words) {
			return deny(strings.Join(entry, " ") + " prints a stored secret")
		}
	}
	if name == "kubectl" && kubectlSecret(rest) {
		return deny("kubectl get secret prints a stored secret")
	}
	if name == "security" {
		words := slices.DeleteFunc(slices.Clone(rest), func(a shell.Arg) bool { return !a.Lit || strings.HasPrefix(a.Text, "-") })
		if len(words) > 0 && strings.HasPrefix(words[0].Text, "find-") && strings.HasSuffix(words[0].Text, "-password") {
			for _, a := range rest {
				if a.Text == "-w" || a.Text == "-g" {
					return deny("security " + words[0].Text + " " + a.Text + " prints a Keychain password")
				}
			}
		}
	}
	return Decision{}
}

// kubectlValued are options of kubectl that always take the next word, which
// may well be "secret". An option missing here is only judged more strictly.
var kubectlValued = map[string]bool{
	"-n": true, "--namespace": true, "--context": true, "--cluster": true, "--user": true,
	"-l": true, "--selector": true, "-L": true, "--label-columns": true,
}

// rawSecrets matches the API path of secrets, not a namespace of that name.
var rawSecrets = regexp.MustCompile(`^/*api/v1/(?:watch/)?(?:namespaces/[^/]*/)?secrets(?:[/?]|$)`)

// kubectlSecret tells whether kubectl gets a secret. The first word after get
// is a list of resource types, unless the words are type/name: then any of
// them may be a secret.
func kubectlSecret(args []shell.Arg) bool {
	var rest []shell.Arg
	for i := 0; i < len(args); i++ {
		if kubectlValued[args[i].Text] {
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	if !selects(rest, []string{"get"}) {
		return false
	}
	raw := slices.ContainsFunc(rest, func(a shell.Arg) bool { return strings.HasPrefix(a.Text+a.Partial, "--raw") })
	for _, a := range rest {
		if raw && rawSecrets.MatchString(strings.TrimPrefix(a.Text+a.Partial, "--raw=")) {
			return true
		}
		types, _, named := strings.Cut(a.Text+a.Partial, "/")
		for kind := range strings.SplitSeq(types, ",") {
			// A type may carry its version and group: secrets.v1.
			kind, _, _ = strings.Cut(strings.ToLower(kind), ".")
			if (kind == "secret" || kind == "secrets") && (named || selects(rest, []string{"get", a.Text})) {
				return true
			}
		}
	}
	return false
}

// selects tells whether args pick the subcommand made of words. Which options
// take a value is not known, so a word right after one may be its value or the
// next word of the subcommand: both are tried. An argument that cannot be told
// from the text is passed over.
func selects(args []shell.Arg, words []string) bool {
	if len(words) == 0 {
		return true
	}
	afterOption := false
	for i, a := range args {
		switch {
		case !a.Lit:
			afterOption = false
		case strings.HasPrefix(a.Text, "-"):
			afterOption = !strings.Contains(a.Text, "=")
		case a.Text == words[0] && selects(args[i+1:], words[1:]):
			return true
		case !afterOption:
			return false
		default:
			afterOption = false
		}
	}
	return false
}

// candidates are the paths an argument may name: itself, the value of a
// --flag=value, the path of a git rev:path, and what a glob expands to.
func (c Context) candidates(a, cmd string) []string {
	out := []string{a}
	if strings.HasPrefix(a, "-") {
		if _, v, ok := strings.Cut(a, "="); ok {
			out = append(out, v)
		}
	}
	if cmd == "git" {
		if i := strings.LastIndex(a, ":"); i > 0 {
			out = append(out, a[i+1:])
		}
	}
	if globMeta.MatchString(a) {
		for _, abs := range c.places(a) {
			if matches, err := filepath.Glob(abs); err == nil {
				out = append(out, matches...)
			}
		}
	}
	return out
}

// places are the files p may be: a relative path counts from the working
// directory and from every directory the line moved to, since a cd may
// depend on a condition or end with a subshell.
func (c Context) places(p string) []string {
	out := []string{c.abs(p)}
	if filepath.IsAbs(p) || p == "~" || strings.HasPrefix(p, "~/") {
		return out
	}
	for _, dir := range c.line.Dirs() {
		if dir != "" {
			out = append(out, dir+string(filepath.Separator)+p)
		}
	}
	return out
}

func (c Context) path(p string) Decision {
	if p == "" {
		return Decision{}
	}
	if procEnvironment.MatchString(p) {
		return deny(p + " holds the environment of a process, secrets included")
	}
	if rule, ok := c.protectedBy(p); ok {
		return denyBy(rule.Pattern, fmt.Sprintf("%s is protected by %q (%s); key names without values: bulkhead keys %s",
			c.show(p), rule.Pattern, rule.Source, c.show(p)))
	}
	return Decision{}
}

// protectedBy is the protect rule that covers p in one of the directories
// the command may run in.
func (c Context) protectedBy(p string) (rules.Rule, bool) {
	for _, abs := range c.places(p) {
		if rule, ok := c.rule(abs, 'r', c.Set.Match); ok {
			return rule, true
		}
	}
	return rules.Rule{}, false
}

// changePath denies changing, creating or removing p when a protect rule
// covers it. A folder counts when a rule names it: looking through every
// folder a command removes would cost too much, and would refuse the removal
// of node_modules over a test key.
func (c Context) changePath(p string) Decision {
	if p == "" {
		return Decision{}
	}
	if procEnvironment.MatchString(p) {
		return c.path(p)
	}
	rule, ok := c.protectedBy(p)
	if !ok {
		return Decision{}
	}
	return denyBy(rule.Pattern, fmt.Sprintf("%s is protected by %q (%s): do not change it; tell the person what to change",
		c.show(p), rule.Pattern, rule.Source))
}

// writePath denies changing p when a read-only rule covers it; tree also
// covers directories that hold a read-only file.
func (c Context) writePath(p string, tree bool) Decision {
	if p == "" {
		return Decision{}
	}
	var rule rules.Rule
	if !slices.ContainsFunc(c.places(p), func(abs string) bool {
		kind := byte('w')
		if tree {
			kind = 't'
		}
		found, ok := c.rule(abs, kind, func(p string) (rules.Rule, bool) { return c.Set.MatchReadonly(p, tree) })
		rule = found
		return ok
	}) {
		return Decision{}
	}
	if rule.Source == rules.GuardSource {
		return denyBy(rule.Pattern, fmt.Sprintf("%s holds bulkhead's protection (%q): read it, but do not change it; ask the person to edit it",
			c.show(p), rule.Pattern))
	}
	return denyBy(rule.Pattern, fmt.Sprintf("%s is read-only by %q (%s): read it, but do not change it; ask the person to edit it",
		c.show(p), rule.Pattern, rule.Source))
}

// editPath checks a file an edit tool would change: it must be neither
// read-only nor protected.
func (c Context) editPath(p string) Decision {
	if d := c.writePath(p, false); d.Deny {
		return d
	}
	return c.changePath(p)
}

// abs is p from the root on, not cleaned.
func (c Context) abs(p string) string { return shell.Line{Cwd: c.Cwd, Home: c.Home}.Abs(p) }

// words is the fallback for a command the parser rejects: each word is
// checked as a path, so a plain read still fails closed.
func (c Context) words(fields []string) Decision {
	for _, f := range fields {
		f = strings.TrimLeft(strings.Trim(f, `"'`), "<>&|")
		if d := c.writePath(f, false); d.Deny {
			return d
		}
		if d := c.path(f); d.Deny {
			return d
		}
	}
	return Decision{}
}

// skipOptions drops leading options, and assignments when env-style.
func skipOptions(args []shell.Arg, assignments bool) []shell.Arg {
	for i, a := range args {
		switch {
		case a.Lit && strings.HasPrefix(a.Text, "-"):
			continue
		case assignments && a.Lit && strings.Contains(a.Text, "="):
			continue
		default:
			return args[i:]
		}
	}
	return nil
}

func deny(reason string) Decision {
	return Decision{Deny: true, Reason: "bulkhead: " + reason}
}

// denyBy is deny with the config pattern that caused it.
func denyBy(pattern, reason string) Decision {
	d := deny(reason)
	d.Rule = pattern
	return d
}
