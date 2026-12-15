package hook

import (
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/keys"
	"github.com/sorokin-vladimir/secret-guard/internal/native"
	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

// Secret is a value from a protected file and the key it belongs to.
type Secret struct {
	Name  string
	Value string
}

const (
	// minSecret is the shortest value worth masking: shorter ones (true, 5432)
	// are not secrets, and masking them would garble ordinary output.
	minSecret = 6
	// maxSecretFile skips files too large to be a secrets file.
	maxSecretFile = 1 << 20
)

// Secrets collects the values of the protected files in the project, longest
// first so a value is never partly masked by a shorter one inside it.
func Secrets(set *rules.Set) ([]Secret, error) {
	files, err := native.Files(set.Root())
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Secret
	add := func(name, value string) {
		if len(value) >= minSecret && !seen[value] {
			seen[value] = true
			out = append(out, Secret{name, value})
		}
	}
	for _, rel := range files {
		abs := filepath.Join(set.Root(), rel)
		if _, ok := set.Match(abs); !ok {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || info.Size() > maxSecretFile {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		values, err := keys.Values(rel, data)
		if err != nil {
			continue
		}
		for name, list := range values {
			for _, v := range list {
				add(name, v)
				if u, err := url.Parse(v); err == nil && u.User != nil {
					if pw, ok := u.User.Password(); ok {
						add(name, pw)
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].Value) > len(out[j].Value) })
	return out, nil
}

// EnvSecrets collects the values of environment variables whose names look
// like secrets (GITHUB_TOKEN, DB_PASSWORD). Such a value often sits in a file
// no rule protects, such as ~/.zshenv, and the agent inherits it anyway.
func EnvSecrets(environ []string) []Secret {
	var out []Secret
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if ok && len(value) >= minSecret && rules.SecretName.MatchString(name) {
			out = append(out, Secret{name, value})
		}
	}
	return out
}

// allSecrets merges secret lists, keeping the first name of a repeated value,
// longest value first so a value is never partly masked by a shorter one.
func allSecrets(lists ...[]Secret) []Secret {
	seen := map[string]bool{}
	var out []Secret
	for _, list := range lists {
		for _, s := range list {
			if !seen[s.Value] {
				seen[s.Value] = true
				out = append(out, s)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Value) > len(out[j].Value) })
	return out
}

// Mask replaces every secret value in s with [REDACTED:NAME], then every
// other token of a known format with [REDACTED:KIND]. Known values go first:
// the key name tells the agent more than the kind.
func Mask(s string, secrets []Secret) (string, bool) {
	changed := false
	for _, sec := range secrets {
		if strings.Contains(s, sec.Value) {
			s = strings.ReplaceAll(s, sec.Value, "[REDACTED:"+sec.Name+"]")
			changed = true
		}
	}
	s, tokens := maskTokens(s)
	return s, changed || tokens
}

// MaskValue masks every string inside a decoded JSON value.
func MaskValue(v any, secrets []Secret) (any, bool) {
	switch x := v.(type) {
	case string:
		return Mask(x, secrets)
	case []any:
		changed := false
		out := make([]any, len(x))
		for i, item := range x {
			var c bool
			out[i], c = MaskValue(item, secrets)
			changed = changed || c
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(x))
		for k, item := range x {
			var c bool
			out[k], c = MaskValue(item, secrets)
			changed = changed || c
		}
		return out, changed
	default:
		return v, false
	}
}
