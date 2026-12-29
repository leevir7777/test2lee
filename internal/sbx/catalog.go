package sbx

// catalog.go reads the Claude Code settings catalog that the workbench serves
// at /claude-catalog.json. The catalog is the full official settings schema
// Code Sandbox 0.4.14 ships (510 leaf settings in 10 categories plus the
// 「常用配置」 shortcut list and the model/effortLevel controls) with the
// 0.4.22 host-env-policy and credential-guard overrides applied. The host
// side keeps the same file so the safety gate can never drift from the page.

import (
	"encoding/json"
	"regexp"
	"strings"
)

type claudeCatalogItem struct {
	Path     string `json:"path"`
	Category string `json:"category"`
	Type     string `json:"type"`
	Label    string `json:"label"`
}

type claudeCatalog struct {
	Version      string              `json:"version"`
	Categories   map[string]string   `json:"categories"`
	Order        []string            `json:"order"`
	Common       []string            `json:"common"`
	Counts       map[string]int      `json:"counts"`
	Total        int                 `json:"total"`
	ProtectedEnv []string            `json:"protected_env"`
	ProtectedTop []string            `json:"protected_top"`
	ForcedEnv    map[string]string   `json:"forced_env"`
	Items        []claudeCatalogItem `json:"items"`
}

var claudeCat = loadClaudeCatalog()

// loadClaudeCatalog parses the embedded catalog. It never returns nil: if the
// embedded file were unreadable (it cannot be in a built binary), the policy
// falls back to the credential list from 0.4.14 and the 0.4.22 forced env.
func loadClaudeCatalog() *claudeCatalog {
	c := &claudeCatalog{}
	data, err := webFS.ReadFile("web/claude-catalog.json")
	if err == nil {
		_ = json.Unmarshal(data, c)
	}
	if len(c.ProtectedEnv) == 0 {
		c.ProtectedEnv = []string{
			"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
			"ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_AWS_API_KEY", "ANTHROPIC_AWS_BASE_URL",
			"ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
			"ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
			"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK",
			"GOOGLE_APPLICATION_CREDENTIALS", "CLAUDE_CODE_OAUTH_TOKEN",
			"CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "CLAUDE_CODE_OAUTH_SCOPES",
		}
	}
	if len(c.ProtectedTop) == 0 {
		c.ProtectedTop = []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh"}
	}
	if len(c.ForcedEnv) == 0 {
		c.ForcedEnv = map[string]string{
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
			"DISABLE_ERROR_REPORTING":                  "1",
			"DO_NOT_TRACK":                             "1",
			"DISABLE_GROWTHBOOK":                       "1",
			"CLAUDE_CODE_ENABLE_TELEMETRY":             "0",
			"BUN_ENABLE_CRASH_REPORTING":               "0",
			"BUN_CRASH_REPORT_URL":                     "",
			"DISABLE_FEEDBACK_COMMAND":                 "1",
			"DISABLE_BUG_COMMAND":                      "1",
			"ENABLE_CLAUDEAI_MCP_SERVERS":              "false",
			"CLAUDE_CODE_ENABLE_CFC":                   "false",
			"DISABLE_AUTOUPDATER":                      "1",
			"CLAUDE_CODE_DISABLE_AUTOUPDATER":          "1",
			"DISABLE_UPDATES":                          "1",
			"DISABLE_INSTALLATION_CHECKS":              "1",
		}
	}
	return c
}

// 0.4.22 host-credential-guard: a name that identifies a credential or a
// session/ingress handle is never accepted from user settings.
var claudeCredentialEnvRe = regexp.MustCompile(`^(ANTHROPIC|CLAUDE)(_[A-Z0-9]+)*_(API_KEY|API_KEY_HELPER|AUTH_TOKEN|OAUTH_TOKEN|OAUTH_REFRESH_TOKEN|OAUTH_SCOPES|CLIENT_SECRET|SECRET|CREDENTIALS?|CREDS)(_[A-Z0-9]+)?$|^CLAUDE_(BRIDGE|TRUSTED_DEVICE|REMOTE_TOOLS|SESSION_INGRESS)_|^CLAUDE_CODE_CUSTOM_OAUTH_URL$|^VOICE_STREAM_BASE_URL$`)

// isProtectedClaudePath reports whether a dotted settings path may not be
// written by the workbench: credentials, API endpoint overrides and auth
// helper commands.
func isProtectedClaudePath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	if name, ok := strings.CutPrefix(path, "env."); ok && !strings.Contains(name, ".") {
		if claudeCredentialEnvRe.MatchString(name) {
			return true
		}
		for _, p := range claudeCat.ProtectedEnv {
			if name == p {
				return true
			}
		}
		return false
	}
	for _, p := range claudeCat.ProtectedTop {
		if path == p || strings.HasPrefix(path, p+".") {
			return true
		}
	}
	return false
}

// forcedClaudeEnv returns the 0.4.22 forced value for an env.* path.
func forcedClaudeEnv(path string) (string, bool) {
	name, ok := strings.CutPrefix(strings.TrimSpace(path), "env.")
	if !ok || strings.Contains(name, ".") {
		return "", false
	}
	v, ok := claudeCat.ForcedEnv[name]
	return v, ok
}

// claudeArrayPath reports whether the catalog defines the item as a list.
func claudeArrayPath(path string) bool {
	for _, it := range claudeCat.Items {
		if it.Path == path {
			return it.Type == "array"
		}
	}
	return false
}
