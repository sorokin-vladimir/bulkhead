package rules

import "regexp"

// SecretName matches environment variable names that usually hold a secret.
var SecretName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL)`)

// DefaultSource marks rules that ship with cippus.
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

// GuardSource marks the read-only rules that keep cippus itself in place.
const GuardSource = "self-protection"

// guardReadonly are the files that hold the protection: the config, the
// hosts' settings and hooks. The agent may read them but not change them, or
// it could switch the protection off. Every Set carries them, whatever the
// config says.
var guardReadonly = []string{
	".cippus.toml",
	"~/.config/cippus/**",
	".claude/settings.json",
	".claude/settings.local.json",
	".claude/cippus.json",
	".claude/cippus.local.json",
	"~/.claude/settings.json",
	"~/.claude/cippus.json",
	".codex/**",
	"~/.codex/config.toml",
	"~/.codex/hooks.json",
	".agents/hooks.json",
	"~/.gemini/config/hooks.json",
	"~/.gemini/antigravity-cli/settings.json",
	".git/hooks/**",
	// The files of bulkhead, as cippus was called up to 0.6.3: its configs
	// count while there are no new ones, and install goes by its ledgers.
	".bulkhead.toml",
	"~/.config/bulkhead/**",
	".claude/bulkhead.json",
	".claude/bulkhead.local.json",
	"~/.claude/bulkhead.json",
}

// DefaultProtect is the built-in list of protected patterns.
func DefaultProtect() []Rule { return toRules(defaultProtect, DefaultSource) }

// DefaultAllow is the built-in list of exceptions to DefaultProtect.
func DefaultAllow() []Rule { return toRules(defaultAllow, DefaultSource) }
