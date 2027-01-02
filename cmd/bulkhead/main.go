// Command bulkhead keeps secret values out of AI coding agents' context.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/core"
	"github.com/sorokin-vladimir/bulkhead/internal/host"
	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/modules"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

// version is set at release build time through -ldflags "-X main.version=...".
var version = "dev"

// env is what the commands read from the outside world, so tests can set it.
type env struct {
	cwd string
	// sessionDir is where the agent's session started, when a hook runs in
	// one and the host tells.
	sessionDir string
	home       string
	codexHome  string
	// stateDir holds what bulkhead keeps for itself, the journal: by default
	// ~/.local/state.
	stateDir string
	// executable is the file of this very program.
	executable string
	environ    []string
	// tty tells whether a person sits at the terminal: then install may ask
	// on prompt and read the answer from in.
	tty    bool
	in     io.Reader
	prompt io.Writer
	// color tells whether the output goes to a terminal that shows color.
	color bool
	// deadline is for the hook; hookDeadline when zero.
	deadline time.Duration
	// answer is what the hook runs within the deadline; the function of that
	// name when nil. A test of a missed deadline needs one that never ends.
	answer func(env, string, host.Event) (string, error)
}

func main() {
	// The hook gets its directory from the event, and has its own answer when
	// something is missing: exiting here would let an output through unmasked.
	hook := len(os.Args) > 1 && os.Args[1] == "hook"
	cwd, err := os.Getwd()
	if err != nil && !hook {
		fmt.Fprintln(os.Stderr, "bulkhead:", err)
		os.Exit(2)
	}
	home, err := os.UserHomeDir()
	if err != nil && !hook {
		fmt.Fprintln(os.Stderr, "bulkhead:", err)
		os.Exit(2)
	}
	codexHome := os.Getenv("CODEX_HOME")
	if codexHome == "" {
		codexHome = filepath.Join(home, ".codex")
	}
	// Without it only the places in PATH are guarded.
	executable, _ := os.Executable()
	e := env{cwd: cwd, home: home, codexHome: codexHome, executable: executable, stateDir: os.Getenv("XDG_STATE_HOME"), environ: os.Environ(),
		tty: isTerminal(os.Stdin) && isTerminal(os.Stderr), in: os.Stdin, prompt: os.Stderr, color: colorOn()}
	os.Exit(runWithInput(os.Args[1:], e, os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, e env, stdout, stderr io.Writer) int {
	return runWithInput(args, e, strings.NewReader(""), stdout, stderr)
}

func runWithInput(args []string, e env, stdin io.Reader, stdout, stderr io.Writer) int {
	code := runCommand(args, e, stdin, stdout, stderr)
	if e.tty && (len(args) == 0 || args[0] != "hook") {
		_, _ = fmt.Fprintf(stderr, "\n%s\n", renamed)
	}
	return code
}

func runCommand(args []string, e env, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, overview())
		return 2
	}
	var (
		out  string
		code int
		err  error
	)
	switch {
	case args[0] == "help" && len(args) > 1:
		out, err = commandHelp(args[1])
	case args[0] == "help" || args[0] == "-h" || args[0] == "--help":
		out = overview()
	case wantsHelp(args[1:]):
		out, err = commandHelp(args[0])
	}
	if out != "" || err != nil {
		return finish(out, code, err, stdout, stderr)
	}
	switch args[0] {
	case "check":
		out, code, err = check(args[1:], e)
	case "keys":
		out, err = listKeys(args[1:], e)
	case "protect":
		out, code, err = protectCmd(args[1:], e)
	case "unprotect":
		out, code, err = unprotectCmd(args[1:], e)
	case "ban":
		out, code, err = banCmd(args[1:], e)
	case "unban":
		out, code, err = unbanCmd(args[1:], e)
	case "install":
		out, code, err = installCmd(args[1:], e)
	case "uninstall":
		out, code, err = uninstallCmd(args[1:], e)
	case "doctor":
		out, code, err = doctorCmd(args[1:], e)
	case "hook":
		out, err = hookCmd(args[1:], e, stdin)
	case "version", "--version", "-v":
		out = "bulkhead " + version + "\n"
	case "docs":
		out = docs()
	case "log":
		out, err = logCmd(args[1:], e)
	default:
		_, _ = fmt.Fprintf(stderr, "bulkhead: unknown command %q\n\n%s", args[0], overview())
		return 2
	}
	return finish(out, code, err, stdout, stderr)
}

// finish prints a command's output, or its error with exit code 2.
func finish(out string, code int, err error, stdout, stderr io.Writer) int {
	if err == nil {
		_, err = io.WriteString(stdout, out)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bulkhead:", err)
		return 2
	}
	return code
}

func check(paths []string, e env) (string, int, error) {
	if len(paths) > 0 && paths[0] == "--" {
		return checkCommand(strings.Join(paths[1:], " "), e)
	}
	if len(paths) == 0 {
		return "", 0, errors.New("check needs at least one path, or -- and a command")
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	on := enabled(cfg)
	// Rules about commands say nothing of a path.
	on.DenyCommands, on.AskCommands, on.Destructive = nil, nil, false
	engine := modules.Engine(set, e.home, on)
	var b strings.Builder
	code := 0
	for _, p := range paths {
		line, protected := checkPath(engine, set, p, e)
		b.WriteString(line)
		if protected {
			code = 1
		}
	}
	return b.String(), code, nil
}

// checkPath says which rule covers p, and under it what each module decides
// about reading and changing it, as the hook would. closed is true when p
// may not be read.
func checkPath(engine core.Engine, set *rules.Set, p string, e env) (text string, closed bool) {
	head, protected := describe(set, p, absPath(e, p))
	a := core.Action{Kind: core.Read, Paths: []string{p}, Cwd: e.cwd, Env: e.environ}
	reads := engine.DecideEach(a)
	a.Kind = core.Write
	changes := engine.DecideEach(a)
	var b strings.Builder
	for i, d := range reads {
		fmt.Fprintf(&b, "  %s: read %s, change %s\n", d.Module, d.Verdict, changes[i].Verdict)
	}
	if d := core.Strictest(reads...); d.Verdict != core.Allow {
		closed = true
		if !protected {
			// No path rule covers it: only the module can tell why.
			head = d.Reason
		}
	}
	return head + "\n" + b.String(), closed || protected
}

// checkCommand shows what each enabled module decides about running cmd in
// the working directory, as the hook would. It exits 1 unless all allow.
func checkCommand(cmd string, e env) (string, int, error) {
	if strings.TrimSpace(cmd) == "" {
		return "", 0, errors.New("check -- needs a command")
	}
	set, cfg, err := load(e)
	if err != nil {
		return "", 0, err
	}
	a := core.Action{Kind: core.Command, Tool: "Bash", Command: cmd, Cwd: e.cwd, Env: e.environ}
	on := enabled(cfg)
	for _, h := range adapters(e, cfg, false) {
		// The hosts differ only in this: with aliases more is refused.
		if on.Aliases == nil && h.InUse(e.home) {
			on.Aliases = h.Aliases(e.home, e.environ).Find
		}
	}
	var b strings.Builder
	code := 0
	for _, d := range modules.Engine(set, e.home, on).DecideEach(a) {
		if d.Verdict == core.Allow {
			fmt.Fprintf(&b, "%s: allow\n", d.Module)
			continue
		}
		code = 1
		fmt.Fprintf(&b, "%s: %s by rule %q: %s\n", d.Module, d.Verdict, d.Rule, d.Reason)
	}
	return b.String(), code, nil
}

// describe says which rule covers the path p, at abs: protected tells a ban
// from a read-only rule or none.
func describe(set *rules.Set, p, abs string) (line string, protected bool) {
	if rule, ok := set.Match(abs); ok {
		return fmt.Sprintf("%s: protected by %q (%s)", p, rule.Pattern, rule.Source), true
	}
	if rule, ok := set.MatchReadonly(abs, false); ok {
		return fmt.Sprintf("%s: read-only by %q (%s)", p, rule.Pattern, rule.Source), false
	}
	return p + ": not protected", false
}

// absPath resolves p against the working directory, and ~/ against home.
func absPath(e env, p string) string {
	switch {
	case strings.HasPrefix(p, "~/"):
		return e.home + p[1:]
	case filepath.IsAbs(p):
		return p
	}
	// Not cleaned: after a link, ".." leads elsewhere than the text says.
	return e.cwd + string(filepath.Separator) + p
}

func listKeys(args []string, e env) (string, error) {
	if len(args) != 1 {
		return "", errors.New("keys needs exactly one file")
	}
	p := args[0]
	if !filepath.IsAbs(p) {
		p = filepath.Join(e.cwd, p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	list, err := keys.Parse(p, data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", args[0], err)
	}
	return keys.Render(list), nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// load reads the config for the project of e and builds its rule set.
func load(e env) (*rules.Set, config.Config, error) {
	roots := e.roots()
	cfg, err := config.Load(e.home, roots...)
	if err != nil {
		return nil, config.Config{}, err
	}
	return setFor(e, roots, cfg), cfg, nil
}

// setFor builds the rule set of cfg for the projects at roots. With the
// secrets module off, the set holds only the self-protection, which no config
// can take away.
func setFor(e env, roots []string, cfg config.Config) *rules.Set {
	if !cfg.SecretsEnabled {
		return rules.New(roots[0], e.home, nil, nil).WithRoots(roots[1:]...).WithPrograms(e.hookPrograms()...)
	}
	return ruleSetAt(e, roots, cfg)
}

// roots are the projects whose rules hold: the one that contains e.cwd. In a
// session it is the one the session started in, whatever directory the agent
// moved to, and then every repository it moved into: a cd must not take any
// rule away.
func (e env) roots() []string {
	if e.sessionDir == "" {
		return []string{projectRoot(e.cwd)}
	}
	main := projectRoot(e.sessionDir)
	out := []string{main}
	top, dir := resolved(main), resolved(e.cwd)
	below := rules.Fold(strings.TrimSuffix(top, string(filepath.Separator)) + string(filepath.Separator))
	inside := strings.HasPrefix(rules.Fold(dir)+string(filepath.Separator), below)
	for d := dir; rules.Fold(d) != rules.Fold(top); d = filepath.Dir(d) {
		if isProject(d) {
			out = append(out, d)
			if !inside {
				break
			}
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	return out
}

// resolved is dir with its links resolved, or dir itself when it is gone.
func resolved(dir string) string {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return filepath.Clean(dir)
}

// ruleSet is every rule of cfg, whether the secrets module is on or not.
func ruleSet(e env, cfg config.Config) *rules.Set { return ruleSetAt(e, e.roots(), cfg) }

func ruleSetAt(e env, roots []string, cfg config.Config) *rules.Set {
	var protect, allow []rules.Rule
	if cfg.UseDefaults {
		protect, allow = rules.DefaultProtect(), rules.DefaultAllow()
	}
	for _, entry := range cfg.Protect {
		protect = append(protect, rules.Rule{Pattern: entry.Pattern, Source: entry.Source})
	}
	for _, entry := range cfg.Allow {
		allow = append(allow, rules.Rule{Pattern: entry.Pattern, Source: entry.Source})
	}
	set := rules.New(roots[0], e.home, protect, allow).WithRoots(roots[1:]...).WithPrograms(e.hookPrograms()...)
	for _, entry := range cfg.Readonly {
		set = set.WithReadonly([]string{entry.Pattern}, entry.Source)
	}
	return set
}

// projectRoot is the nearest directory up from dir holding .git or the project
// config; dir itself when there is none.
func projectRoot(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		if isProject(d) {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}

func isProject(dir string) bool {
	for _, marker := range []string{".git", ".bulkhead.toml"} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	return false
}
