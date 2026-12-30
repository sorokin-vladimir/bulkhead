package rules

import "regexp"

// SecretName matches environment variable names that usually hold a secret.
var SecretName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL)`)

// DefaultSource marks rules that ship with bulkhead.
const DefaultSource = "default"

// The lists never overlap: hosts cannot carve an exception out of a deny
// glob, so dotenv files are named one by one instead of ".env.*".
var defaultProtect = []string{
	// dotenv files, by convention
	".env",
	".env.local",
	".env.*.local",
	".env.dev",
	".env.development",
	".env.prod",
	".env.production",
	".env.staging",
	".env.test",
	"*.env",
	// keys and certificates
	"*.pem",
	"*.key",
	"*.p12",
	"*.pfx",
	"id_rsa",
	"id_dsa",
	"id_ecdsa",
	"id_ed25519",
	// credential files in a project
	".netrc",
	".pgpass",
	".git-credentials",
	"secrets/**",
	// credential files in the home directory; SSH keys are caught by name above
	"~/.gnupg/**",
	"~/.aws/credentials",
	"~/.docker/config.json",
	"~/.kube/config",
	"~/.config/gh/hosts.yml",
	"~/.npmrc",
	"~/.pypirc",
}

var defaultAllow = []string{
	".env.example",
	".env.sample",
	".env.template",
	".env.dist",
	"*.pub",
}

// GuardSource marks the read-only rules that keep bulkhead itself in place.
const GuardSource = "self-protection"

// guardReadonly are the files that hold the protection: the config, the
// hosts' settings and hooks. The agent may read them but not change them, or
// it could switch the protection off. Every Set carries them, whatever the
// config says.
var guardReadonly = []string{
	".bulkhead.toml",
	"~/.config/bulkhead/**",
	".claude/settings.json",
	".claude/settings.local.json",
	".claude/bulkhead.json",
	".claude/bulkhead.local.json",
	"~/.claude/settings.json",
	"~/.claude/bulkhead.json",
	".codex/**",
	"~/.codex/config.toml",
	"~/.codex/hooks.json",
	".agents/hooks.json",
	"~/.gemini/config/hooks.json",
	"~/.gemini/antigravity-cli/settings.json",
	".git/hooks/**",
}

// DefaultProtect is the built-in list of protected patterns.
func DefaultProtect() []Rule { return toRules(defaultProtect, DefaultSource) }

// DefaultAllow is the built-in list of exceptions to DefaultProtect.
func DefaultAllow() []Rule { return toRules(defaultAllow, DefaultSource) }
