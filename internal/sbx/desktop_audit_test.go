package sbx

import (
	"bytes"
	"testing"
)

func TestMacDesktopAuditLanguages(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		script, err := workspaceAsset("app.js", lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, issue := range []string{"audit_timeout", "audit_cancelled", "audit_failed"} {
			hint := macAuditMessage(issue, lang == "en-US")
			if hint == "" || !bytes.Contains(script, []byte(hint)) {
				t.Errorf("missing %s UI message for %s: %q", lang, issue, hint)
			}
		}
		if macAuditMessage("signature_invalid", lang == "en-US") != "" {
			t.Errorf("signature rejection must not be classified as an interrupted audit")
		}
	}
}
