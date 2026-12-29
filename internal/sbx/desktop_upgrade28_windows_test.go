//go:build windows

package sbx

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func TestDesktop28UpgradeAdvice(t *testing.T) {
	valid := claudeinject.InstallAudit{Version: "20.3155.1", ExeVersion: "20.3155.1", ExeSignatureValid: true, ExeSignatureStatus: "Valid", SignedOnly: true, OriginalTreeValid: true, VerifiedFiles: 109, ExpectedASARHash: "test", ASAROriginal: true, ASAROriginalKnown: true}
	for _, tc := range []struct {
		name, issue string
		ready       bool
		edit        func(*claudeinject.InstallAudit)
	}{
		{"eligible signed original", "", true, func(a *claudeinject.InstallAudit) {}},
		{"different PE version", "version_mismatch", false, func(a *claudeinject.InstallAudit) { a.VersionMismatch = true }},
		{"damaged official directory", "official_files", false, func(a *claudeinject.InstallAudit) { a.OriginalTreeValid = false }},
		{"unsupported intact release", "unsupported_version", false, func(a *claudeinject.InstallAudit) {
			a.SignedOnly = false
			a.ExpectedASARHash = ""
			a.ASAROriginalKnown = false
			a.ASAROriginal = false
		}},
		{"invalid signature", "", false, func(a *claudeinject.InstallAudit) {
			a.ExeSignatureValid = false
			a.ExeSignatureError = "private-account"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := valid
			tc.edit(&a)
			st := desktopStatusFromAudit(&claudeinject.DesktopInstall{Exe: "private-account"}, "", &a)
			view := st.publicDesktopStatus()
			data, err := json.Marshal(view)
			if err != nil || strings.Contains(string(data), "private-account") || st.Ready != tc.ready || view["ready"] != tc.ready || st.Issue != tc.issue {
				t.Fatal("wrong readiness or unsafe status")
			}
			if tc.issue != "" && view["issue"] != tc.issue {
				t.Fatal("lost upgrade guidance")
			}
			if tc.issue == "unsupported_version" && (!strings.Contains(st.Error, "更新 Lee Sandbox") || strings.Contains(st.Error, "修复")) {
				t.Fatal("unsupported version confused with damaged installation")
			}
		})
	}
	for _, lang := range []string{"zh-CN", "en-US"} {
		js, err := workspaceAsset("app.js", lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"unsupported_version", "version_mismatch", "inventory_unavailable", "upgrade_incomplete", "official_files"} {
			if !strings.Contains(string(js), kind) {
				t.Fatal("missing upgrade label", lang, kind)
			}
		}
	}
}
