package commands

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/files"
	pathrules "github.com/sorokin-vladimir/bulkhead/internal/rules"
	"github.com/sorokin-vladimir/bulkhead/internal/shell"
)

// The built-in list: commands that delete what neither git nor a new build
// brings back. The person is asked about each, unless a look at the disk shows
// that nothing would be lost.

const (
	ruleRemove = "rm -r"
	ruleFind   = "find -delete"
)

// Destructive returns the module with the built-in list turned on.
func (m *Module) Destructive() *Module {
	out := *m
	out.destructive = true
	out.temps = []string{"/tmp", "/var/tmp", "/var/folders"}
	return &out
}

// surroundings is what the commands around the one being judged do to it. It
// is shared by all commands of a line.
type surroundings struct {
	// elsewhere counts the commands being walked that run others on another
	// machine or in a container.
	elsewhere int
	// filled are the placeholders xargs puts its input in place of.
	filled []string
}

// elsewhere are the commands that run others where bulkhead cannot look.
var elsewhere = map[string]bool{
	"ssh": true, "docker": true, "podman": true, "nerdctl": true, "docker-compose": true, "kubectl": true, "vagrant": true,
}

func (s *surroundings) enter(c shell.Call) {
	if elsewhere[c.Name] {
		s.elsewhere++
	}
	if c.Name != "xargs" && c.Name != "gxargs" {
		return
	}
	for i, a := range c.Args {
		for _, option := range []string{"-I", "-J", "--replace="} {
			text, ok := strings.CutPrefix(a.Text, option)
			if ok && text == "" && i+1 < len(c.Args) {
				text = c.Args[i+1].Text
			}
			if ok && text != "" {
				s.filled = append(s.filled, text)
			}
		}
	}
}

func (s *surroundings) leave(c shell.Call) {
	if elsewhere[c.Name] {
		s.elsewhere--
	}
}

// fills tells whether another command puts something of its own into text.
func (s *surroundings) fills(text string) bool {
	return strings.Contains(text, "{}") || slices.ContainsFunc(s.filled, func(f string) bool { return strings.Contains(text, f) })
}

// deletion is a command that deletes folders with all they hold.
type deletion struct {
	rule    string
	targets []shell.Arg
	// through is true when a link stands for the folder it leads to.
	through bool
}

// deletes reads c as one.
func deletes(c shell.Call) (deletion, bool) {
	switch c.Name {
	case "rm", "grm":
		return removes(c.Args)
	case "find", "gfind":
		return finds(c.Args)
	case "xargs", "gxargs":
		// It adds its input to the targets.
		for i, a := range c.Args {
			if name := shell.CommandName(a.Text); name == "rm" || name == "grm" {
				d, ok := removes(c.Args[i+1:])
				d.targets = nil
				return d, ok
			}
		}
	}
	return deletion{}, false
}

// longRecursive may be cut short, as GNU's rm allows.
const longRecursive = "--recursive"

func removes(args []shell.Arg) (deletion, bool) {
	d := deletion{rule: ruleRemove}
	recursive, options, dropped := false, true, false
	for _, a := range args {
		text := a.Text + a.Partial
		switch {
		case text == "":
			// An empty variable: the shell drops it, or rm refuses it.
			dropped = true
		case options && text == "--":
			options = false
		case options && len(text) > 1 && text[0] == '-':
			long := len(text) > 2 && text == longRecursive[:min(len(text), len(longRecursive))]
			recursive = recursive || long || shell.ShortFlag(text, 'r') || shell.ShortFlag(text, 'R')
		default:
			d.targets = append(d.targets, a)
		}
	}
	return d, recursive && (len(d.targets) > 0 || !dropped)
}

func finds(args []shell.Arg) (deletion, bool) {
	d := deletion{rule: ruleFind, through: true}
	if !slices.ContainsFunc(args, func(a shell.Arg) bool { return a.Text == "-delete" }) {
		return d, false
	}
	for i := 0; i < len(args); i++ {
		text := args[i].Text + args[i].Partial
		if text == "-H" || text == "-L" || text == "-P" || strings.HasPrefix(text, "-O") {
			continue
		}
		if text == "-D" {
			i++
			continue
		}
		if strings.HasPrefix(text, "-") || text == "(" || text == "!" {
			break
		}
		d.targets = append(d.targets, args[i])
	}
	if len(d.targets) == 0 {
		d.targets = []shell.Arg{{Text: ".", Lit: true}}
	}
	return d, true
}

const (
	cannotTell  = ": the text does not tell what it deletes"
	cannotLook  = ": it runs on another machine or in a container, where bulkhead cannot look"
	noWayBack   = "the project is not in git, so nothing brings it back"
	gitIsSilent = ": git did not tell whether it has all of it"
)

// destroys asks about c when it is on the list and something would be lost.
func (j judge) destroys(l shell.Line, c shell.Call) core.Decision {
	d, ok := deletes(c)
	if !ok {
		return core.Decision{}
	}
	why := ""
	switch {
	case j.around.elsewhere > 0:
		why = cannotLook
	case len(d.targets) == 0:
		why = cannotTell
	default:
		why = j.loses(l, d)
	}
	if why == "" {
		return core.Decision{}
	}
	return ask(d.rule, fmt.Sprintf("`%s`%s", shownCommand(l, c), l.Show(why, shortestShown)))
}

// ask is the question about a command of the list.
func ask(rule, what string) core.Decision {
	return core.Decision{Verdict: core.Ask, Module: Name, Rule: rule, Reason: "bulkhead: " + what + ". Allow it?"}
}

const (
	// shortestShown is the shortest value of a variable that goes by its name.
	shortestShown = 6
	// longestShown is how many characters of a command a question quotes.
	longestShown = 100
)

func shownCommand(l shell.Line, c shell.Call) string {
	words := []string{c.Name}
	for _, a := range c.Args {
		words = append(words, a.Text+a.Partial)
	}
	text := []rune(strings.Join(strings.Fields(l.Show(strings.Join(words, " "), shortestShown)), " "))
	if len(text) > longestShown {
		return string(text[:longestShown]) + "..."
	}
	return string(text)
}

// loses says what d deletes for good, and nothing when that is nothing.
func (j judge) loses(l shell.Line, d deletion) string {
	g := ground{home: j.m.home, project: resolved(l.Cwd), temps: j.temps(l), verb: "deletes"}
	if d.rule == ruleFind {
		g.verb = "deletes files in"
	}
	g.repo = repoOf(g.project)
	if g.repo != "" {
		g.project = g.repo
	}
	var inGit []string
	for _, a := range d.targets {
		if !a.Lit || j.around.fills(a.Text) || strings.HasPrefix(a.Text, "~") && a.Text != "~" && !strings.HasPrefix(a.Text, "~/") {
			return cannotTell
		}
		paths, ok := places(l, a.Text)
		if !ok {
			return cannotTell
		}
		for _, p := range paths {
			p, there, err := resolve(p, d.through)
			if err != nil {
				return ": bulkhead cannot look at " + a.Text
			}
			if !there {
				continue
			}
			why, ask := g.judge(p)
			if why != "" {
				return fmt.Sprintf(" %s %s for good: %s", g.verb, g.show(p), why)
			}
			if ask {
				inGit = append(inGit, p)
			}
		}
	}
	return g.notInGit(inGit, l.Environ)
}

// ground is what bulkhead knows of the disk around a command.
type ground struct {
	home    string
	project string
	// repo is the repository of the project, or empty.
	repo  string
	temps []string
	// verb says what the command does to a target.
	verb string
}

// temps are the folders for temporary files, with their links resolved.
func (j judge) temps(l shell.Line) []string {
	list := j.m.temps
	if own, _ := l.Environment("TMPDIR"); filepath.IsAbs(l.Native(own)) {
		list = append(slices.Clone(list), own)
	}
	var out []string
	for _, t := range list {
		// A variable that names half the disk makes none of it temporary.
		if t = resolved(l.Native(t)); !within(resolved(j.m.home), t) {
			out = append(out, t)
		}
	}
	return out
}

// judge tells why p, which is there, must not go without a question. When it
// depends on what git has, ask is true.
func (g ground) judge(p string) (why string, ask bool) {
	holds := func(t string) bool { return within(t, p) }
	switch {
	case slices.ContainsFunc(g.temps, func(t string) bool { return same(t, p) }):
		return "it is the whole folder for temporary files", false
	case !slices.ContainsFunc(g.temps, holds) && slices.ContainsFunc(g.temps, func(t string) bool { return within(p, t) }):
		return "", false
	case holds(g.project):
		return "it holds the whole project", false
	case !within(p, g.project):
		return "it is outside the project", false
	case g.repo == "":
		return noWayBack, false
	case slices.ContainsFunc(parts(g.project, p), func(s string) bool { return strings.EqualFold(s, ".git") }):
		return "it holds the history of the project", false
	case isRepository(p):
		return "it is a git repository of its own", false
	}
	return "", true
}

// show names p for the person: from the project, or from the home folder.
func (g ground) show(p string) string {
	if !same(p, g.project) && within(p, g.project) {
		return filepath.ToSlash(strings.Join(parts(g.project, p), "/"))
	}
	return files.Tilde(resolved(g.home), p)
}

// maxMatches is how many files a glob may name before the folder they are in
// is judged instead.
const maxMatches = 200

// places lists the paths a target may name. ok is false when the text does
// not tell the folder it starts from.
func places(l shell.Line, text string) (paths []string, ok bool) {
	dirs := []string{""}
	if l.Lost(text) {
		return nil, false
	}
	text = l.Native(text)
	if text == "~" || strings.HasPrefix(text, "~/") {
		text = l.Home + text[1:]
	} else if !filepath.IsAbs(text) {
		dir := l.Dir()
		if dir == "" {
			return nil, false
		}
		dirs = []string{dir + "/"}
		// When a cd fails, the line may go on where it was.
		if _, err := os.Stat(dir); err != nil && dir != l.Cwd {
			dirs = append(dirs, l.Cwd+"/")
		}
	}
	for _, dir := range dirs {
		paths = append(paths, expand(dir, text)...)
	}
	return paths, true
}

// expand lists what the shell makes of a word with a glob in it.
func expand(dir, text string) []string {
	if !strings.ContainsAny(text, "*?[") {
		return []string{dir + text}
	}
	var out []string
	if _, err := os.Lstat(dir + text); err == nil {
		out = append(out, dir+text)
	}
	before := text[:strings.LastIndex(text[:strings.IndexAny(text, "*?[")], "/")+1]
	folder := dir + before
	if folder == "" {
		folder = "."
	}
	rest := strings.TrimRight(text[len(before):], "/")
	pattern := strings.Split(rest, "/")
	// Go reads ** as *, and finds nothing behind a dot or an empty name.
	if strings.Contains(rest, "**") || slices.ContainsFunc(pattern, func(s string) bool { return s == "" || s == "." || s == ".." }) {
		return append(out, folder)
	}
	matches, err := fs.Glob(os.DirFS(folder), rest)
	if err != nil || len(matches) > maxMatches {
		return append(out, folder)
	}
	for _, m := range matches {
		// The shell leaves hidden files out, unless the pattern has the dot.
		hidden := false
		for i, s := range strings.Split(m, "/") {
			hidden = hidden || i < len(pattern) && s[0] == '.' && !strings.HasPrefix(pattern[i], ".")
		}
		if !hidden {
			out = append(out, folder+m)
		}
	}
	return out
}

// resolve gives the real path of what rm deletes at p. A link itself is all
// that goes, unless a slash follows it or through is set.
func resolve(p string, through bool) (path string, there bool, err error) {
	gone := func(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) }
	trimmed := strings.TrimRightFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator })
	if trimmed == "" || trimmed == filepath.VolumeName(p) {
		return filepath.Clean(p), true, nil
	}
	if _, err := os.Lstat(trimmed); err != nil {
		if gone(err) {
			err = nil
		}
		return "", false, err
	}
	at := strings.LastIndexAny(trimmed, `/`+string(filepath.Separator)) + 1
	base := trimmed[at:]
	if through || trimmed != p || base == "." || base == ".." {
		path, err = filepath.EvalSymlinks(trimmed)
	} else {
		path, err = filepath.EvalSymlinks(trimmed[:at])
		path = filepath.Join(path, base)
	}
	if err != nil {
		if gone(err) {
			err = nil
		}
		return "", false, err
	}
	return path, true, nil
}

// resolved is p with its links resolved, or p when it is not there.
func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// within tells whether p is dir or inside it.
func within(p, dir string) bool {
	rel, err := filepath.Rel(pathrules.Fold(dir), pathrules.Fold(p))
	return err == nil && filepath.IsLocal(rel)
}

func same(a, b string) bool { return pathrules.Fold(a) == pathrules.Fold(b) }

// parts are the names on the way from dir to p inside it.
func parts(dir, p string) []string {
	rel, err := filepath.Rel(pathrules.Fold(dir), pathrules.Fold(p))
	if err != nil || rel == "." {
		return nil
	}
	n := strings.Count(rel, string(filepath.Separator)) + 1
	all := strings.Split(p, string(filepath.Separator))
	return all[max(0, len(all)-n):]
}
