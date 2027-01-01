//go:build darwin

package claudeinject

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Anthropic's Developer ID team. This is the same designated requirement the
// desktop install path verifies before launch; it is read-only and does not
// participate in the ASAR injection.
const macClaudePublisher = `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "Q6L2SF6YDW"`
const macClaudeRequirement = `identifier "com.anthropic.claudefordesktop" and ` + macClaudePublisher

// InspectExeSignature verifies the macOS code signature of Claude Desktop.
//
// Unlike Windows, macOS Claude does NOT embed the ElectronAsar integrity fuse
// (verified against Claude-20.12914.0-universal: the Mach-O contains no
// [{"file":"resources\app.asar" marker). Injection therefore only rewrites
// app.asar, a bundle resource, and never touches the Mach-O code signature.
// The executable's Developer ID / notarization stays valid, which is exactly
// why Claude still launches after injection.
func InspectExeSignature(exe string) ExeSignatureInfo {
	if _, err := os.Stat(exe); err != nil {
		return ExeSignatureInfo{Status: "Missing", Error: err.Error()}
	}
	app := macBundleRoot(exe)
	if app == "" {
		return ExeSignatureInfo{Status: "not_a_bundle", Error: "cannot resolve the enclosing Claude.app from " + exe}
	}
	// 1. Recursive, strict verification of the whole bundle (executable and
	//    nested helper code).
	if err := exec.Command("/usr/bin/codesign", "--verify", "--deep", "--strict", app).Run(); err != nil {
		return ExeSignatureInfo{Status: "invalid", Error: "codesign verify failed: " + err.Error()}
	}
	// 2. Designated requirement: bundle identifier + Anthropic Team ID.
	if err := exec.Command("/usr/bin/codesign", "--verify", "-R="+macClaudeRequirement, app).Run(); err != nil {
		return ExeSignatureInfo{Status: "publisher_mismatch", Error: err.Error()}
	}
	return ExeSignatureInfo{Valid: true, Status: "valid", ProductVersion: readMacBundleVersion(app)}
}

var exeSignatureInspector = InspectExeSignature

func VerifyExeSignature(exe string) error {
	info := exeSignatureInspector(exe)
	if info.Valid {
		return nil
	}
	if info.Error != "" {
		return errors.New(info.Error)
	}
	return errors.New("invalid executable signature")
}

func VerifyOriginal(install *DesktopInstall) error {
	if install == nil || install.Exe == "" {
		return errOriginalMissing
	}
	if _, err := os.Stat(install.Exe); err != nil {
		return err
	}
	info := exeSignatureInspector(install.Exe)
	if info.Valid {
		return nil
	}
	return fmt.Errorf("原始可执行文件签名无效：%s", info.Status)
}

// macBundleRoot walks upward from the executable to the enclosing ".app"
// directory. It returns "" when exe is not inside a .app bundle.
func macBundleRoot(exe string) string {
	return appBundleRoot(exe)
}

var errOriginalMissing = errorString("Claude Desktop installation is not located")

type errorString string

func (e errorString) Error() string { return string(e) }
