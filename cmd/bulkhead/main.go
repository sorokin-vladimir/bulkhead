// Command bulkhead keeps secret values out of AI coding agents' context.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/bulkhead/internal/config"
	"github.com/sorokin-vladimir/bulkhead/internal/keys"
	"github.com/sorokin-vladimir/bulkhead/internal/rules"
)

const usage = `usage: bulkhead <command> [args]

commands:
  check <path>...   tell whether each path is protected or read-only, and by
                    which rule
  keys <file>       list the key names in a secrets file, without values
  install --host claude|codex [--strict] [--dry-run] [--rules-update install|report]
                    write the host's read bans into this project's settings;
                    --strict also turns the sandbox on; --rules-update says
                    whether a session start writes missing rules or only
                    reports them (asked once on a terminal)
  doctor            check that the protection is in place and works
  hook --host claude|codex
                    answer one hook event from stdin (called by the host)
  version           print the version

exit codes: 0 ok, 1 check found a protected path or doctor found a failure, 2 error
`

// version is set at release build time through -ldflags "-X main.version=...".
var version = "dev"

// env is what the commands read from the outside world, so tests can set it.
type env struct {
	cwd       string
	home      string
	codexHome string
	environ   []string
	// tty tells whether a person sits at the terminal: then install may ask
	// on prompt and read the answer from in.
	tty    bool
	in     io.Reader
	prompt io.Writer
}

func main() {
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "bulkhead:", err)
		os.Exit(2)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "bulkhead:", err)
		os.Exit(2)
	}
	codexHome := os.Getenv("CODEX_HOME")
	if codexHome == "" {
		codexHome = filepath.Join(home, ".codex")
	}
	e := env{cwd: cwd, home: home, codexHome: codexHome, environ: os.Environ(),
		tty: isTerminal(os.Stdin) && isTerminal(os.Stderr), in: os.Stdin, prompt: os.Stderr}
	os.Exit(runWithInput(os.Args[1:], e, os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, e env, stdout, stderr io.Writer) int {
	return runWithInput(args, e, strings.NewReader(""), stdout, stderr)
}

func runWithInput(args []string, e env, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	var (
		out  string
		code int
		err  error
	)
	switch args[0] {
	case "check":
		out, code, err = check(args[1:], e)
	case "keys":
		out, err = listKeys(args[1:], e)
	case "install":
		out, err = installCmd(args[1:], e)
	case "doctor":
		out, code, err = doctorCmd(e)
	case "hook":
		out, err = hookCmd(args[1:], e, stdin)
	case "version", "--version":
		out = "bulkhead " + version + "\n"
	case "help", "-h", "--help":
		out = usage
	default:
		_, _ = fmt.Fprintf(stderr, "bulkhead: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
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
	if len(paths) == 0 {
		return "", 0, errors.New("check needs at least one path")
	}
	set, err := loadSet(e)
	if err != nil {
		return "", 0, err
	}
	var b strings.Builder
	code := 0
	for _, p := range paths {
		abs := p
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(e.cwd, p)
		}
		if rule, ok := set.Match(abs); ok {
			fmt.Fprintf(&b, "%s: protected by %q (%s)\n", p, rule.Pattern, rule.Source)
			code = 1
		} else if rule, ok := set.MatchReadonly(abs, false); ok {
			fmt.Fprintf(&b, "%s: read-only by %q (%s)\n", p, rule.Pattern, rule.Source)
		} else {
			fmt.Fprintf(&b, "%s: not protected\n", p)
		}
	}
	return b.String(), code, nil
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

// loadSet builds the rule set for the project that contains e.cwd.
func loadSet(e env) (*rules.Set, error) {
	set, _, err := load(e)
	return set, err
}

// load reads the config for the project that contains e.cwd and builds its
// rule set. With the secrets module off, the set holds only the
// self-protection, which no config can take away.
func load(e env) (*rules.Set, config.Config, error) {
	root := projectRoot(e.cwd)
	cfg, err := config.Load(e.home, root)
	if err != nil {
		return nil, config.Config{}, err
	}
	if !cfg.SecretsEnabled {
		return rules.New(root, e.home, nil, nil), cfg, nil
	}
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
	set := rules.New(root, e.home, protect, allow)
	for _, entry := range cfg.Readonly {
		set = set.WithReadonly([]string{entry.Pattern}, entry.Source)
	}
	return set, cfg, nil
}

// projectRoot is the nearest directory up from dir holding .git or the project
// config; dir itself when there is none.
func projectRoot(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		for _, marker := range []string{".git", ".bulkhead.toml"} {
			if _, err := os.Stat(filepath.Join(d, marker)); err == nil {
				return d
			}
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}
