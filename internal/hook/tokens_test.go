package hook

import (
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

// fill is n characters that look random. The fake tokens are put together at
// run time, so no secret scanner takes this file for a leak.
func fill(n int) string {
	return strings.Repeat("a1B2c3D4e5F6g7H8i9J0", n/20+1)[:n]
}

func pemKey(label, body string) string {
	return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----"
}

// post runs one tool output through the hook in a project with no secrets
// files and no secret variables, so only the format can give a token away.
func post(t *testing.T, output string) string {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	v := handle(t, Claude, rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()), map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Bash",
		"tool_response": output,
	})
	if v == nil {
		return output
	}
	hso, _ := v["hookSpecificOutput"].(map[string]any)
	updated, _ := hso["updatedToolOutput"].(string)
	return updated
}

func TestTokensAreMaskedByFormat(t *testing.T) {
	for _, tc := range []struct{ name, token, kind string }{
		{"GitHub classic", "ghp_" + fill(36), "github-token"},
		{"GitHub OAuth", "gho_" + fill(36), "github-token"},
		{"GitHub user-to-server", "ghu_" + fill(36), "github-token"},
		{"GitHub server", "ghs_" + fill(36), "github-token"},
		{"GitHub server with a JWT", "ghs_123456_" + fill(40) + "." + fill(80) + "." + fill(43), "github-token"},
		{"GitHub refresh", "ghr_" + fill(76), "github-token"},
		{"GitHub fine-grained", "github_pat_" + fill(22) + "_" + fill(59), "github-token"},
		{"Anthropic", "sk-ant-api03-" + fill(50) + "-_" + fill(43), "anthropic-key"},
		{"OpenAI project", "sk-proj-" + fill(60) + "-_" + fill(60), "openai-key"},
		{"OpenAI legacy", "sk-" + fill(48), "openai-key"},
		{"AWS key id", "AKIA" + "Q3EGRZ7TLM2KPW5X", "aws-access-key-id"},
		{"AWS temporary key id", "ASIA" + "Q3EGRZ7TLM2KPW5X", "aws-access-key-id"},
		{"Slack bot", "xoxb-" + "123456789012-1234567890123-" + fill(24), "slack-token"},
		{"Slack user", "xoxp-" + "123456789012-123456789012-" + fill(32), "slack-token"},
		{"Stripe secret", "sk_live_" + fill(24), "stripe-key"},
		{"Stripe restricted", "rk_live_" + fill(99), "stripe-key"},
	} {
		want := "[REDACTED:" + tc.kind + "]"
		for _, around := range []string{
			"%", "key: %\n", `{"key":"%"}`, "https://u:%@host/x", "KEY=% other", "%,%",
			`line\n%\n`, "\x1b[32m%\x1b[0m", "PREFIX_%",
		} {
			in := strings.ReplaceAll(around, "%", tc.token)
			if got := post(t, in); got != strings.ReplaceAll(around, "%", want) {
				t.Errorf("%s in %q: got %q", tc.name, around, got)
			}
		}
	}
}

func TestPrivateKeyBlocksAreMasked(t *testing.T) {
	const want = "[REDACTED:private-key]"
	lines := fill(64) + "\n" + fill(64) + "\nc2hvcnQ="
	for _, label := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"} {
		if got := post(t, "before\n"+pemKey(label, lines)+"\nafter"); got != "before\n"+want+"\nafter" {
			t.Errorf("%s: got %q", label, got)
		}
	}
	for name, in := range map[string]string{
		"escaped in JSON": `{"k":"` + strings.ReplaceAll(pemKey("PRIVATE KEY", lines), "\n", `\n`) + `"}`,
		"with headers":    pemKey("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n"+lines),
		"numbered lines":  "1\t" + strings.ReplaceAll(pemKey("PRIVATE KEY", lines), "\n", "\n2\t"),
		"cut by head":     "-----BEGIN " + "PRIVATE KEY-----\n" + fill(64) + "\n" + fill(64) + "\n",
	} {
		got := post(t, in)
		if !strings.Contains(got, want) || strings.Contains(got, fill(16)) || strings.Contains(got, "c2hvcnQ") {
			t.Errorf("%s: got %q", name, got)
		}
	}
	two := pemKey("PRIVATE KEY", lines) + "\nbetween\n" + pemKey("PRIVATE KEY", lines)
	if got := post(t, two); got != want+"\nbetween\n"+want {
		t.Errorf("two keys: got %q", got)
	}
}

func TestTextThatOnlyResemblesATokenStays(t *testing.T) {
	for _, s := range []string{
		"tokens start with ghp_, github_pat_, sk-ant-, sk-, AKIA, xoxb- or sk_live_",
		"ghp_your_token_here", "ghp_xxxx", "github_pat_...", "sk-ant-api03-...", "sk-your-key",
		"xoxb-your-token-goes-right-here-please",
		"task-proj-move-the-whole-billing-module-to-the-new-service",
		"disk-" + fill(48),
		"sk_test_" + fill(24),
		"AKIA" + "IOSFODNN7EXAMPLE",
		"AKIA" + fill(40),
		"commit 868cc93a1b2c3d4e5f60718293a4b5c6d7e8f901",
		"sha256:" + strings.Repeat("0123456789abcdef", 4),
		"-----BEGIN " + "PRIVATE KEY----- opens a private key block, -----END " + "PRIVATE KEY----- closes it",
		pemKey("PUBLIC KEY", fill(64)),
		pemKey("CERTIFICATE", fill(64)),
	} {
		if got := post(t, s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
}

func TestAKnownValueKeepsItsKeyName(t *testing.T) {
	set, _ := maskProject(t)
	token := "ghp_" + fill(36)
	v := handleIn(t, Claude, set, []string{"GITHUB_TOKEN=" + token}, map[string]any{
		"hook_event_name": "PostToolUse", "tool_name": "Bash",
		"tool_response": "mine " + token + " other ghp_" + strings.Repeat("Z9", 18),
	})
	hso, _ := v["hookSpecificOutput"].(map[string]any)
	if got := hso["updatedToolOutput"]; got != "mine [REDACTED:GITHUB_TOKEN] other [REDACTED:github-token]" {
		t.Errorf("got %v", got)
	}
}
