package keys

import (
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Formats that say which of their fields is the secret. The others, a login
// or an address, stay readable in output.

// toolConfigs are config files of well-known tools that hold a credential
// among plain settings: the login, the cluster, the address. Masking those
// would garble every git remote or kubectl table.
var toolConfigs = []string{".aws/credentials", ".kube/config", ".docker/config.json", "gh/hosts.yml", ".pypirc"}

func isToolConfig(name string) bool {
	name = "/" + filepath.ToSlash(name)
	return slices.ContainsFunc(toolConfigs, func(c string) bool { return strings.HasSuffix(name, "/"+c) })
}

var secretWord = regexp.MustCompile(`(?i)token|passw|secret|key|credential|^auth$`)

// secretField tells by its name whether a key of a tool config holds a
// credential. Two of kubectl's hold the path of one instead.
func secretField(name string) bool {
	last := name[strings.LastIndexByte(name, '.')+1:]
	return secretWord.MatchString(last) && last != "client-key" && last != "tokenFile"
}

// parseNetrc reads a password per machine.
func parseNetrc(text string) ([]entry, error) {
	var out []entry
	host := ""
	whole := true
	macro := false
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			macro = false
			continue
		}
		if macro || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := netrcField.FindAllString(line, -1)
		for i := 0; i < len(fields); i++ {
			next := func() string {
				if i+1 >= len(fields) {
					whole = false
					return ""
				}
				i++
				return unquote(fields[i])
			}
			switch fields[i] {
			case "machine":
				host = next()
			case "default":
				host = "default"
			case "login", "account":
				next()
			case "password":
				out = append(out, entry{name: host, kind: Host, values: []string{next()}})
			case "macdef":
				macro = true
				i = len(fields)
			default:
				whole = false
			}
		}
	}
	return result(out, whole)
}

var netrcField = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|\S+`)

// parsePgpass reads host:port:database:user:password lines, where a
// backslash escapes a colon or a backslash.
func parsePgpass(text string) ([]entry, error) {
	var out []entry
	whole := true
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var fields []string
		start := 0
		for i := 0; i < len(line) && len(fields) < 4; i++ {
			switch line[i] {
			case '\\':
				i++
			case ':':
				fields = append(fields, line[start:i])
				start = i + 1
			}
		}
		if len(fields) < 4 {
			whole = false
			continue
		}
		// The file shows the escaped form, the program that uses it the other.
		raw := line[start:]
		values := []string{pgUnescape.Replace(raw)}
		if values[0] != raw {
			values = append(values, raw)
		}
		out = append(out, entry{name: fields[0], kind: Host, values: values})
	}
	return result(out, whole)
}

var pgUnescape = strings.NewReplacer(`\\`, `\`, `\:`, `:`)

// parseGitCredentials reads one URL per line. A URL without a password holds
// the token in the place of the user.
func parseGitCredentials(text string) ([]entry, error) {
	var out []entry
	whole := true
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.User == nil || u.Host == "" {
			whole = false
			continue
		}
		secret, ok := u.User.Password()
		if !ok {
			secret = u.User.Username()
		}
		out = append(out, entry{name: u.Host, kind: Host, values: []string{secret}})
	}
	return result(out, whole)
}

func result(entries []entry, whole bool) ([]entry, error) {
	if !whole || len(entries) == 0 {
		return entries, ErrNoNames
	}
	return entries, nil
}

var (
	npmSecret   = regexp.MustCompile(`(?:^|:)(?:_authToken|_auth|_password)$`)
	npmRegistry = regexp.MustCompile(`^//([^/:]+)`)
	envRef      = regexp.MustCompile(`^\$\{[^}]*\}$`)
)

// parseNpmrc reads key=value lines, where only the credentials are secret and
// a ${NAME} is a reference, not a value.
func parseNpmrc(text string) []entry {
	out := parseINI(npmKeys(text))
	for i, e := range out {
		out[i].name = strings.ReplaceAll(e.name, npmColon, ":")
		out[i].plain = !npmSecret.MatchString(out[i].name) || len(e.values) == 1 && envRef.MatchString(e.values[0])
		if m := npmRegistry.FindStringSubmatch(out[i].name); m != nil {
			out[i].kind, out[i].label = Host, m[1]
		}
	}
	return out
}

// npmColon stands for the colon inside a key while the line is read as INI,
// where a colon would end the key.
const npmColon = "\x01"

func npmKeys(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if key, value, ok := strings.Cut(l, "="); ok {
			lines[i] = strings.ReplaceAll(key, ":", npmColon) + "=" + value
		}
	}
	return strings.Join(lines, "\n")
}
