//go:build windows

package claudeinject

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// exeSignatureInspector is the test seam for Authenticode results. Production
// uses InspectExeSignature; tests never need to mutate a real executable.
var exeSignatureInspector = InspectExeSignature

var (
	trustDLL       = windows.NewLazySystemDLL("wintrust.dll")
	providerData   = trustDLL.NewProc("WTHelperProvDataFromStateData")
	providerSigner = trustDLL.NewProc("WTHelperGetProvSignerFromChain")
	providerCert   = trustDLL.NewProc("WTHelperGetProvCertFromChain")
)

// Inspect the leaf from the chain WinVerifyTrust actually accepted, while
// its state is live. A second lookup by file name could see a different file
// or a different signer from the same bundle.
func isAnthropicSigner(state windows.Handle) bool {
	if state == 0 || providerData.Find() != nil || providerSigner.Find() != nil || providerCert.Find() != nil {
		return false
	}
	data, _, _ := providerData.Call(uintptr(state))
	if data == 0 {
		return false
	}
	signer, _, _ := providerSigner.Call(data, 0, 0, 0) // primary signer, not the timestamp
	if signer == 0 {
		return false
	}
	p, _, _ := providerCert.Call(signer, 0)
	// The first two fields of CRYPT_PROVIDER_CERT are cbStruct and pCert.
	type providerCertHeader struct {
		size uint32
		cert *windows.CertContext
	}
	leaf := *(**providerCertHeader)(unsafe.Pointer(&p))
	if leaf == nil || uintptr(leaf.size) < unsafe.Sizeof(*leaf) || leaf.cert == nil {
		return false
	}
	oid := append([]byte("2.5.4.10"), 0) // subject organizationName
	var name [256]uint16
	n := windows.CertGetNameString(leaf.cert, windows.CERT_NAME_ATTR_TYPE, 0, unsafe.Pointer(&oid[0]), &name[0], uint32(len(name)))
	return n > 1 && n < uint32(len(name)) && strings.EqualFold(windows.UTF16ToString(name[:n]), "Anthropic, PBC")
}

// inspectExeSignature uses the same WinVerifyTrust policy as the original
// internal/sbx/desktop_check_windows.go implementation. The sbx checker
// delegates here so status reporting and launch admission share one read-only
// implementation.
func InspectExeSignature(exe string) ExeSignatureInfo {
	return inspectFileSignature(exe, 0)
}

func inspectFileSignature(exe string, file windows.Handle) ExeSignatureInfo {
	if exe == "" {
		return ExeSignatureInfo{Status: "Missing", Error: "executable path is empty"}
	}
	if _, err := os.Stat(exe); err != nil {
		return ExeSignatureInfo{Status: "Missing", Error: err.Error()}
	}

	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return ExeSignatureInfo{Status: "Unknown", Error: err.Error()}
	}
	info := windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: path,
		File:     file,
	}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&info),
	}
	action := &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, action, &data)
	official := verifyErr == nil && isAnthropicSigner(data.StateData)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, action, &data)

	if verifyErr == nil {
		if !official {
			return ExeSignatureInfo{Status: "UnexpectedPublisher", Error: "无法确认签名发布者为 Anthropic, PBC，请从官方渠道获取 Claude Desktop"}
		}
		return ExeSignatureInfo{Valid: true, Status: "Valid", ProductVersion: signedProductVersion(exe)}
	}

	status, mismatch := signatureStatus(verifyErr)
	return ExeSignatureInfo{
		Valid:        false,
		Status:       status,
		HashMismatch: mismatch,
		Error:        verifyErr.Error(),
	}
}

// The directory describes the package. The signed PE supplies an
// independent version, so a partial upgrade cannot pair a new directory
// and resource bundle with an authentic EXE from a different release.
func signedProductVersion(exe string) string {
	var handle windows.Handle
	size, err := windows.GetFileVersionInfoSize(exe, &handle)
	if err != nil || size == 0 || size > 4<<20 {
		return ""
	}
	data := make([]byte, size)
	block := unsafe.Pointer(&data[0])
	if windows.GetFileVersionInfo(exe, 0, size, block) != nil {
		return ""
	}
	var version *windows.VS_FIXEDFILEINFO
	var length uint32
	if windows.VerQueryValue(block, `\`, unsafe.Pointer(&version), &length) != nil || version == nil || uintptr(length) < unsafe.Sizeof(*version) || version.Signature != 0xFEEF04BD {
		return ""
	}
	return productVersionString(version.ProductVersionMS, version.ProductVersionLS)
}

func productVersionString(ms, ls uint32) string {
	if ms == 0 && ls == 0 {
		return ""
	}
	return strings.TrimSuffix(fmt.Sprintf("%d.%d.%d.%d", ms>>16, uint16(ms), ls>>16, uint16(ls)), ".0")
}

// VerifyExeSignature returns an error unless the executable has a valid
// Authenticode signature. It is intentionally read-only.
func VerifyExeSignature(exe string) error {
	info := InspectExeSignature(exe)
	if info.Valid {
		return nil
	}
	return errors.New(info.Error)
}

// VerifyOriginal enforces that the located original executable is still
// Authenticode-valid before any staging or launch work. It never writes to
// the original installation.
func VerifyOriginal(install *DesktopInstall) error {
	if install == nil || install.Exe == "" {
		return errors.New("Claude Desktop installation is not located")
	}
	if _, err := os.Stat(install.Exe); err != nil {
		return fmt.Errorf("Claude Desktop executable is missing: %w", err)
	}
	info := exeSignatureInspector(install.Exe)
	if info.Valid {
		return nil
	}
	guidance := "请从 Anthropic 官方渠道重新安装或修复 Claude Desktop，确认原始 claude.exe 签名有效后再使用沙箱；LeeSandbox 不会改写或覆盖原始安装目录。"
	if info.HashMismatch {
		guidance = "检测到 claude.exe 的 Authenticode 哈希不匹配，说明原可执行文件可能已被旧版注入逻辑原地改写。请不要继续启动该原始文件；可使用显式 `claude-desktop --repair-legacy` 恢复已备份的原始 exe，或从官方渠道重装。"
	}
	return fmt.Errorf("Claude Desktop 原始可执行文件签名无效（%s）：%s\n%s", info.Status, info.Error, guidance)
}

func signatureStatus(err error) (string, bool) {
	var errno windows.Errno
	if !errors.As(err, &errno) {
		return "VerifyFailed", false
	}
	switch uint32(errno) {
	case 0x80096010: // TRUST_E_BAD_DIGEST
		return "HashMismatch", true
	case 0x800B0100: // TRUST_E_NOSIGNATURE
		return "Unsigned", false
	case 0x800B0111: // TRUST_E_EXPLICIT_DISTRUST
		return "ExplicitlyDistrusted", false
	case 0x800B0109: // CERT_E_UNTRUSTEDROOT
		return "UntrustedRoot", false
	case 0x800B010A: // CERT_E_UNTRUSTEDTESTROOT
		return "UntrustedTestRoot", false
	case 0x800B0101: // CERT_E_EXPIRED
		return "Expired", false
	case 0x800B010C: // CERT_E_REVOCATION_FAILURE
		return "RevocationCheckFailed", false
	default:
		return "VerifyFailed", false
	}
}
